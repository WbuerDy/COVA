#!/usr/bin/env python3
"""One supervised replay of a verified historical terminal, never on-policy RL."""
from __future__ import annotations

import argparse
from copy import deepcopy
import importlib
import hashlib
import math
import json
from pathlib import Path
import sys
from types import SimpleNamespace

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from scripts.training.compare_evidence_correction_runs import (
    read_json, read_jsonl, sha256, training_dir, verify_files, verify_receipts,
)
from contract_evidence.learning.evidence_completion_training import (
    completion_advantages, encode_decision, preflight_episode, select_verified_terminal_correction,
)
from scripts.training.train_evidence_completion import apply_verified_terminal_correction, serializable
from scripts.training.train_evidence_rl import policy_logprobs, sample_action


def load_replay(run, *, initial_adapter=None, tokenizer=None, group=29):
    """Validate receipts, real source replay, teacher and exact tokens on CPU first."""
    try:
        training=training_dir(run)
        receipts=verify_receipts(training,['run.json','training-views.jsonl','rollout-trajectories.jsonl'])
        metadata=read_json(training/'run.json');config=metadata['config']
        parent=Path(initial_adapter).resolve() if initial_adapter is not None else training/'adapter-sft'
        verify_files(parent,metadata['sft_adapter_files'])
        actual={str(p.relative_to(parent)):sha256(p) for p in parent.rglob('*') if p.is_file()}
        if actual!=metadata['sft_adapter_files']:
            raise ValueError('Selected initial adapter files differ from committed SFT parent')
        sampled=[r for r in read_jsonl(training/'rollout-trajectories.jsonl') if r.get('group')==group]
        if len(sampled)!=config['group_size'] or sorted(r['trajectory'] for r in sampled)!=list(range(config['group_size'])):
            raise ValueError('Historical group has missing/duplicate sampled records')
        sampled.sort(key=lambda r:r['trajectory'])
        episode=sampled[0]['training_view'];view_id=episode['view_id']
        matches=[r for r in read_jsonl(training/'training-views.jsonl')
                 if r.get('phase')=='rl' and r.get('training_view',{}).get('view_id')==view_id]
        if len(matches)!=1:raise ValueError('Historical RL view missing or ambiguous')
        outer=matches[0]
        item=dict(episode=deepcopy(outer['training_view']), **{k:deepcopy(outer[k]) for k in
            ('demonstrations','preflight','initial_state','base_episode_id','view_seed','exposure_index','base_episode_visit')})
        for row in sampled:
            if (row['training_view']!=item['episode'] or row['initial_state']!=item['initial_state']
                or row['base_episode_id']!=item['base_episode_id'] or row['view_seed']!=item['view_seed']):
                raise ValueError('Historical sampled record does not match prepared RL view')
        environment=importlib.import_module(config['reward_module'])
        root=config['root']
        environment._validate_initial_state(item['episode'],item['initial_state'],root)
        if tokenizer is None:
            from transformers import AutoTokenizer
            tokenizer=AutoTokenizer.from_pretrained(config['model'],local_files_only=True)
            if tokenizer.pad_token_id is None:tokenizer.pad_token_id=tokenizer.eos_token_id
        encoding=dict(max_length=config['max_length'],max_new_tokens=config['max_new_tokens'])
        rebuilt=preflight_episode(item['episode'],tokenizer,environment,root=root,
            initial_state=item['initial_state'],teacher_retrieval_policy=config['teacher_retrieval_policy'],**encoding)
        if rebuilt['demonstrations']!=item['demonstrations'] or rebuilt['preflight']!=item['preflight']:
            raise ValueError('Prepared teacher/source/token replay differs from captured view')
        for row in sampled:
            state=deepcopy(item['initial_state'])
            for i,decision in enumerate(row['decisions']):
                if decision['state']!=state or decision['index']!=i:
                    raise ValueError('Historical sampled pre-action state/index mismatch')
                encoded=encode_decision(item['episode'],state,tokenizer,environment,**encoding)
                if any(encoded[k]!=decision[k] for k in ('messages','prompt_ids','prompt_text','target_text','target_ids')):
                    raise ValueError('Historical prompt token/text replay mismatch')
                if tokenizer.decode(decision['action_ids'],skip_special_tokens=True)!=decision['action_text']:
                    raise ValueError('Historical sampled action token/text mismatch')
                next_state=environment.step(item['episode'],state,decision['action_text'],root=root)
                if next_state!=decision['next_state'] or next_state['tool_results'][len(state['tool_results']):]!=decision['tool_results']:
                    raise ValueError('Historical actual source/tool replay mismatch')
                state=next_state
            if state!=row['final_state'] or environment.score_state(item['episode'],state)!=row['diagnostics'] or row['reward']!=row['diagnostics']['reward']:
                raise ValueError('Historical sampled outcome/reward replay mismatch')
        advantages,info=completion_advantages([r['diagnostics'] for r in sampled],
                                                safety_gate=config['safe_terminal_advantages'])
        selection=select_verified_terminal_correction(item,sampled,info=info)
        if selection is None:raise ValueError('Historical group has no eligible exact verified terminal teacher')
        teacher=selection['decision']
        encoded=encode_decision(item['episode'],teacher['state'],tokenizer,environment,
                                action=teacher['target_text'],**encoding)
        if encoded!=teacher:raise ValueError('Selected teacher target/prompt tokens differ after re-tokenization')
        return dict(training=str(training),initial_adapter=str(parent.resolve()),group=group,metadata=metadata,
            item=item,trajectories=sampled,advantages=advantages,info=info,selection=selection,
            hashes=dict(receipt_checksums_sha256=sha256(training/'receipt-checksums.json'),
                consumed_receipts={k:receipts[k] for k in ('run.json','training-views.jsonl','rollout-trajectories.jsonl')},
                initial_adapter_files=actual),tokenizer=tokenizer,environment=environment)
    except (KeyError,TypeError,OSError) as error:
        raise ValueError(f'Malformed historical replay artifact: {error}') from error



def _tensor_receipts(tensors):
    import torch
    return {name:dict(shape=list(tensor.shape),dtype=str(tensor.dtype),
        sha256=hashlib.sha256(tensor.contiguous().view(torch.uint8).numpy().tobytes()).hexdigest())
        for name,tensor in tensors.items()}


def measure_once(model, tokenizer, replay, args, environment):
    """Measure one genuine action-only update, without requiring a favorable outcome."""
    import torch
    parameters=dict(model.named_parameters())
    actor={name:p.detach().cpu().clone() for name,p in parameters.items() if p.requires_grad}
    reference={name:p.detach().cpu().clone() for name,p in parameters.items() if '.reference.' in name}
    if not actor or not reference or any(parameters[name].requires_grad for name in reference):
        raise ValueError('Actor/reference must exist and reference must be frozen')
    teacher=replay['selection']['decision']

    def observe():
        model.eval()
        with torch.no_grad():
            nll=float(-policy_logprobs(model,teacher['prompt_ids'],teacher['target_ids'],1.0).mean())
        if not math.isfinite(nll):raise ValueError('Nonfinite target NLL')
        ids,text=sample_action(model,tokenizer,teacher['prompt_ids'],args,sample=False)
        next_state=environment.step(replay['item']['episode'],deepcopy(teacher['state']),text,root=args.root)
        return dict(target_nll=nll,action_ids=ids,action_text=text,next_state=next_state,
                    diagnostics=environment.score_state(replay['item']['episode'],next_state))

    before=observe()
    optimizer=torch.optim.AdamW([p for p in parameters.values() if p.requires_grad],lr=2e-5,weight_decay=0.0)
    correction=apply_verified_terminal_correction(model,replay['item'],replay['trajectories'],optimizer,args,info=replay['info'])
    if not correction['optimizer_updated']:raise ValueError('Validated terminal did not receive its one correction')
    after=observe()
    actor_after={name:parameters[name].detach().cpu().clone() for name in actor}
    reference_after={name:parameters[name].detach().cpu().clone() for name in reference}
    changed=[name for name in actor if not torch.equal(actor[name],actor_after[name])]
    reference_exact=all(torch.equal(reference[name],reference_after[name]) for name in reference)
    reference_frozen=all(not parameters[name].requires_grad for name in reference)
    finite=all(torch.isfinite(parameter).all().item() for parameter in parameters.values())
    steps=[int(state['step']) for state in optimizer.state.values()]
    checks=dict(actor_weights_finite=finite,changed_actor_tensors=changed,reference_exact=reference_exact,
                reference_frozen=reference_frozen,adam_parameter_steps=steps)
    return dict(kind='supervised historical-state replay diagnostic',is_on_policy_rl=False,
        optimizer_steps=1,teacher_correction_optimizer_steps=1,rl_optimizer_steps=0,
        learning_rate=2e-5,max_grad_norm=1.0,seed=42,temperature_for_target_nll=1.0,
        teacher_target_tokens=len(teacher['target_ids']),before=before,after=after,checks=checks,
        correction=serializable(correction),
        integrity_passed=finite and bool(changed) and reference_exact and reference_frozen and bool(steps) and all(step==1 for step in steps),
        tensor_receipts=dict(actor_before=_tensor_receipts(actor),actor_after=_tensor_receipts(actor_after),
            reference_before=_tensor_receipts(reference),reference_after=_tensor_receipts(reference_after)),
        limitations=['Supervised replay of historical state; no on-policy RL or generalization evidence.',
            'Historical actor/optimizer not recovered; committed pre-RL SFT parent and fresh optimizer.',
            'Parent may already produce the correct greedy action; this one step is never repeated or tuned.'])


def parser():
    result=argparse.ArgumentParser(description=__doc__)
    result.add_argument('--run',required=True,help='Immutable historical run root or training directory')
    result.add_argument('--group',type=int,default=29)
    result.add_argument('--initial-adapter',help='Committed parent; default RUN/training/adapter-sft')
    result.add_argument('--output',required=True)
    result.add_argument('--validate-only',action='store_true',help='CPU/source/token preflight only; no model loading')
    return result


def main(argv=None):
    args=parser().parse_args(argv)
    output=Path(args.output)
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError('Use a new empty output directory')
    replay=load_replay(args.run,initial_adapter=args.initial_adapter,group=args.group)
    output.mkdir(parents=True,exist_ok=True)
    validation={k:serializable(v) for k,v in replay.items() if k not in ('tokenizer','environment')}
    (output/'validation.json').write_text(json.dumps(validation,indent=2,allow_nan=False)+'\n')
    if args.validate_only:return 0
    import torch
    from transformers import AutoModelForCausalLM,set_seed
    from peft import PeftModel
    if not torch.cuda.is_available():raise RuntimeError('Replay update requires CUDA; use --validate-only for CPU')
    set_seed(42)
    torch.backends.cuda.matmul.allow_tf32=False
    torch.backends.cudnn.benchmark=False
    torch.use_deterministic_algorithms(True,warn_only=True)
    model=AutoModelForCausalLM.from_pretrained(replay['metadata']['config']['model'],local_files_only=True,
        dtype=torch.bfloat16,attn_implementation='sdpa').to('cuda')
    model.config.use_cache=False
    if getattr(model.config,'attention_dropout',0.0)!=0.0:raise ValueError('Base attention dropout must be zero')
    model=PeftModel.from_pretrained(model,replay['initial_adapter'],is_trainable=True,adapter_name='default')
    model.load_adapter(replay['initial_adapter'],adapter_name='reference',is_trainable=False)
    model.set_adapter('default')
    for layer in model.modules():
        if isinstance(layer,torch.nn.Dropout):layer.p=0.0
    model.enable_input_require_grads()
    model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={'use_reentrant':False})
    settings=SimpleNamespace(**replay['metadata']['config'])
    settings.verified_terminal_correction=True;settings.max_grad_norm=1.0
    result=measure_once(model,replay['tokenizer'],replay,settings,replay['environment'])
    result.update(group=replay['group'],hashes=replay['hashes'],initial_adapter=replay['initial_adapter'])
    (output/'diagnostic.json').write_text(json.dumps(result,indent=2,allow_nan=False)+'\n')
    (output/'receipt-checksums.json').write_text(json.dumps({p.name:sha256(p) for p in output.iterdir() if p.is_file()},indent=2)+'\n')
    print(json.dumps(dict(output=str(output),integrity_passed=result['integrity_passed'],
        target_nll_before=result['before']['target_nll'],target_nll_after=result['after']['target_nll'])))
    return 0 if result['integrity_passed'] else 1


if __name__=='__main__':sys.exit(main())
