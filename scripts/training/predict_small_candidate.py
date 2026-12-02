#!/usr/bin/env python3
"""Deterministic offline candidate inference and optional heldout base/LoRA comparison."""
import argparse
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from contract_evidence.learning.small_model_training import (atomic_json, directory_hashes, evaluate_predictions,
    file_sha256, run_predictions, sha256, aggregate_usage)
from scripts.training.train_small_candidate import model_identity


def parser():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',required=True,help='One ordinary record JSON, or isolated heldout rows JSONL')
    p.add_argument('--mode',choices=['full_record','dataset_windows'],default='full_record')
    p.add_argument('--split',choices=['validation','test'],default='validation')
    p.add_argument('--final-test-evaluation',action='store_true')
    p.add_argument('--model',default='.models/Qwen2.5-Coder-3B-Instruct')
    p.add_argument('--model-provenance',default='work/small-model-candidates-20261112/model-provenance.json')
    p.add_argument('--adapter')
    p.add_argument('--compare-base',action='store_true',help='Write .base.json and .comparison.json alongside tuned artifact')
    p.add_argument('--output',required=True)
    p.add_argument('--window-lines',type=int,default=80)
    p.add_argument('--window-overlap',type=int,default=20)
    p.add_argument('--max-windows',type=int,default=32)
    p.add_argument('--max-candidates',type=int,default=16)
    p.add_argument('--max-new-tokens',type=int,default=512)
    p.add_argument('--max-input-tokens',type=int,default=3584)
    p.add_argument('--device',default='cuda')
    p.add_argument('--seed',type=int,default=42)
    return p


def load_inputs(args):
    path=Path(args.input)
    if args.mode=='dataset_windows':
        if args.split=='test' and not args.final_test_evaluation:
            raise ValueError('Test set requires --final-test-evaluation; use validation for development')
        manifest_path=path.parent/'manifest.json'
        manifest=json.loads(manifest_path.read_text(encoding='utf-8'))
        if not manifest.get('training_ready'):
            raise ValueError('Heldout corpus is not training ready')
        if file_sha256(path)!=manifest['outputs'][args.split]['sha256']:
            raise ValueError('Heldout input hash differs from declared split')
        rows=[json.loads(line) for line in path.read_text(encoding='utf-8').splitlines() if line.strip()]
        if len(rows)!=manifest['counts'][args.split]:
            raise ValueError('Heldout row count mismatch')
        return rows,dict(split=args.split,manifest_sha256=file_sha256(manifest_path),input_sha256=file_sha256(path))
    record=json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(record,dict):
        raise ValueError('Full-source input must be one record object')
    return [record],dict(input_sha256=file_sha256(path))


def publish_prediction_status(path, current, phase_usage, **updates):
    """One command ledger for all phases; also used on every failure path."""
    current.update(updates,phase_usage=phase_usage,usage=aggregate_usage(phase_usage.values()))
    current['calls_attempted']=current['usage']['calls_attempted']
    atomic_json(path,current)


def main(argv=None):
    args=parser().parse_args(argv)
    out=Path(args.output)
    status_path=out.with_suffix(out.suffix+'.status.json')
    if out.exists() or (args.compare_base and (out.with_suffix('.base.json').exists() or out.with_suffix('.comparison.json').exists())):
        raise ValueError('Refusing to overwrite prediction artifact; choose a fresh output')
    status=dict(status='pending',started_at=time.time(),config=vars(args))
    phase_usage={}
    phase_status={}
    def publish_status(**updates):
        publish_prediction_status(status_path,status,phase_usage,phase_status=phase_status,**updates)
    publish_status()
    try:
        if min(args.max_input_tokens,args.max_new_tokens,args.max_windows,args.max_candidates)<1:
            raise ValueError('Token/window/candidate limits must be positive')
        if args.compare_base and (not args.adapter or args.mode!='dataset_windows'):
            raise ValueError('--compare-base requires --adapter and heldout dataset_windows')
        rows,input_identity=load_inputs(args)
        identity=model_identity(args.model,args.model_provenance)
        from transformers import AutoModelForCausalLM, AutoTokenizer, set_seed
        import torch
        set_seed(args.seed)
        tokenizer=AutoTokenizer.from_pretrained(args.model,local_files_only=True)
        identity.update(adapter_path=None,adapter_files={},
            tokenizer_files={name:identity['base_files'][name] for name in ['tokenizer.json','tokenizer_config.json','vocab.json','merges.txt']},
            chat_template_sha256=sha256(tokenizer.chat_template))
        if args.max_input_tokens+args.max_new_tokens>32768:
            raise ValueError('Requested sequence exceeds first-run Qwen context policy')
        status.update(status='running',stage='loading')
        publish_status()
        model=AutoModelForCausalLM.from_pretrained(args.model,local_files_only=True,dtype=torch.bfloat16)
        model.to(args.device).eval()
        def generate(ids):
            tensor=torch.tensor([ids],dtype=torch.long,device=args.device)
            with torch.inference_mode():
                output=model.generate(input_ids=tensor,attention_mask=torch.ones_like(tensor),do_sample=False,
                    max_new_tokens=args.max_new_tokens,pad_token_id=tokenizer.pad_token_id,eos_token_id=tokenizer.eos_token_id,
                    use_cache=True)
            torch.cuda.synchronize() if args.device.startswith('cuda') else None
            output_ids=output[0,len(ids):].tolist()
            return dict(output_token_ids=output_ids,raw_output=tokenizer.decode(output_ids,skip_special_tokens=True))
        def predict(destination, model_info, phase):
            phase_status[phase]='running'
            def progress(artifact):
                artifact['input']=input_identity
                artifact['run_state']='running'
                atomic_json(destination,artifact)
                phase_usage[phase]=artifact['usage']
                publish_status(stage='predicting',current_phase=phase,updated_at=time.time())
            artifact=run_predictions(rows,tokenizer,generate,model_info,mode=args.mode,
                window_lines=args.window_lines,window_overlap=args.window_overlap,max_windows=args.max_windows,
                max_candidates=args.max_candidates,max_new_tokens=args.max_new_tokens,max_input_tokens=args.max_input_tokens,
                on_progress=progress)
            artifact.update(input=input_identity,run_state='completed',seed=args.seed)
            if args.mode=='dataset_windows':
                artifact['evaluation']=evaluate_predictions(artifact['records'],rows)
            atomic_json(destination,artifact)
            phase_usage[phase]=artifact['usage']
            phase_status[phase]='failed' if artifact['usage']['unknown_usage_calls'] else 'completed'
            publish_status()
            return artifact
        baseline=None
        if args.compare_base:
            baseline=predict(out.with_suffix('.base.json'),dict(identity),'base')
        if args.adapter:
            publish_status(stage='adapter_loading',current_phase='tuned')
            from peft import PeftModel
            adapter_path=Path(args.adapter)
            files=directory_hashes(adapter_path)
            binding_path=adapter_path.parent/'adapter-identity.json'
            if not binding_path.exists():
                raise ValueError('Adapter requires sibling adapter-identity.json from completed trainer')
            binding=json.loads(binding_path.read_text(encoding='utf-8'))
            if binding['files']!=files or binding['base']['revision']!=identity['revision'] or binding['base']['base_files']!=identity['base_files']:
                raise ValueError('Adapter/base hash binding mismatch')
            model=PeftModel.from_pretrained(model,str(adapter_path),local_files_only=True).eval()
            identity.update(adapter_path=str(adapter_path.resolve()),adapter_files=files)
        artifact=predict(out,identity,'tuned' if args.adapter else 'base')
        if baseline:
            atomic_json(out.with_suffix('.comparison.json'),dict(schema='elsa-small-candidate-comparison-v1',
                input=input_identity,base_artifact_sha256=file_sha256(out.with_suffix('.base.json')),
                tuned_artifact_sha256=file_sha256(out),base=baseline['evaluation'],tuned=artifact['evaluation'],
                phase_usage=phase_usage,phase_status=phase_status,usage=aggregate_usage(phase_usage.values()),
                caveat='Same frozen heldout rows, deterministic generation. Incomplete positive annotations; no safety inference or controlled downstream insufficient-reduction claim.'))
        failed=any(usage['unknown_usage_calls'] for usage in phase_usage.values())
        publish_status(status='failed' if failed else 'completed',completed_at=time.time(),
                       error='One or more model calls failed; see phase artifacts' if failed else None)
        return int(failed)
    except BaseException as exc:
        status.update(status='failed',error=f'{type(exc).__name__}: {exc}',failed_at=time.time())
        active=status.get('current_phase')
        if active:
            phase_status[active]='failed'
        publish_status()
        raise


if __name__=='__main__':
    raise SystemExit(main())
