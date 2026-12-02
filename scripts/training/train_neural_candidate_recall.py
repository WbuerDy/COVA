#!/usr/bin/env python3
"""Fresh-base LoRA with actual trie-decision CE and external atomic set recall."""
import argparse
import importlib.metadata
import json
from pathlib import Path
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path: sys.path.insert(0,str(ROOT))
from contract_evidence.learning.neural_decision_training import (encode_decision_corpus,
    pad_decision_features, constrained_decision_loss, checkpoint_is_better)
from contract_evidence.learning.small_model_training import (atomic_json,file_sha256,
    directory_hashes,validate_tokenizer)
from scripts.training.train_small_candidate import model_identity


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data',default='datasets/neural-native-public-20261117')
    p.add_argument('--model',default='.models/Qwen2.5-Coder-3B-Instruct')
    p.add_argument('--model-provenance',default='work/small-model-candidates-20261112/model-provenance.json')
    p.add_argument('--output',required=True)
    p.add_argument('--epochs',type=float,default=3)
    p.add_argument('--batch-size',type=int,default=2)
    p.add_argument('--gradient-accumulation-steps',type=int,default=4)
    p.add_argument('--max-length',type=int,default=8192)
    p.add_argument('--max-new-proposals',type=int,choices=range(4),default=3)
    p.add_argument('--learning-rate',type=float,default=1e-4)
    p.add_argument('--rank',type=int,default=16)
    p.add_argument('--lora-alpha',type=int,default=32)
    p.add_argument('--seed',type=int,default=42)
    p.add_argument('--gradient-checkpointing',action=argparse.BooleanOptionalAction,default=True)
    p.add_argument('--include-auxiliary',action=argparse.BooleanOptionalAction,default=True)
    p.add_argument('--loss-mode',choices=['decision-constrained'],default='decision-constrained')
    p.add_argument('--checkpoint-metric',choices=['external-recall-at-k'],default='external-recall-at-k')
    p.add_argument('--preprocess-only',action='store_true')
    return p


def require_native_protocol(manifest, *, preprocess_only=False):
    if (manifest.get('protocol')!='neural-anchors-v1'
            or manifest.get('native_supervision_schema')!='neural-native-supervision-v1'
            or manifest.get('compiler_binding_schema')!='primary-source-v2'):
        raise ValueError('fresh source-bound native protocol required')
    measured = manifest.get('yield_report',{}).get('deployable',{})
    sufficient = all(type(measured.get(split,{}).get(key)) is int and measured[split][key] >= minimum
        for split, limits in {'train':{'targets':30,'groups':10},'validation':{'targets':10,'groups':5}}.items()
        for key,minimum in limits.items())
    if not preprocess_only and (not sufficient or not manifest.get('training_ready')
            or not manifest.get('yield_report',{}).get('training_authorized')):
        raise ValueError('measured deployable native yield is below the fixed training threshold')


def load_native_corpus(directory):
    directory = Path(directory); manifest_path=directory/'manifest.json'
    manifest = json.loads(manifest_path.read_text()); result = dict(manifest=manifest,manifest_sha256=file_sha256(manifest_path))
    require_native_protocol(manifest,preprocess_only=True)
    allow_path = directory/'allowlist.json'
    if file_sha256(allow_path) != manifest['allowlist_sha256']: raise ValueError('native allowlist hash mismatch')
    allow = json.loads(allow_path.read_text())
    denied = set(allow['denied_groups'])
    admitted = {s['source_sha256']:(s['split'],s['group_id']) for s in allow['sources']}
    if any(s not in {'train','validation'} or g in denied for s,g in admitted.values()):
        raise ValueError('native allowlist contains denied source groups')
    seen = set(); split_groups = {}
    for split in ('train','validation'):
        path=directory/(split+'.jsonl')
        if file_sha256(path)!=manifest['outputs'][split]['sha256']: raise ValueError('native split hash mismatch')
        rows=[json.loads(l) for l in path.read_text().splitlines() if l.strip()]
        if len(rows)!=manifest['counts'][split]: raise ValueError('native row count mismatch')
        for row in rows:
            if (row['split']!=split or row['id'] in seen
                    or admitted.get(row['source_sha256'])!=(split,row['group_id'])):
                raise ValueError('native split/id/source-group mismatch')
            seen.add(row['id'])
            if split_groups.setdefault(row['group_id'],split)!=split: raise ValueError('native source group leakage')
        result[split]=rows
        spec=manifest['required_positive_targets'][split]; required_path=directory/spec['path']
        if file_sha256(required_path)!=spec['sha256']: raise ValueError('required target inventory hash mismatch')
        result[split+'_required']=json.loads(required_path.read_text())
        if any(t.get('split')!=split or admitted.get(t['source_sha256'])!=(split,t['group_id']) for t in result[split+'_required']):
            raise ValueError('required target source group is outside admitted split')
    spec=manifest['target_groups']; sidecar_path=directory/spec['path']
    if file_sha256(sidecar_path)!=spec['sha256']: raise ValueError('native target sidecar hash mismatch')
    result['target_groups']=json.loads(sidecar_path.read_text())
    return result


def build_training_arguments(args, *, use_cpu=False):
    from transformers import TrainingArguments
    return TrainingArguments(output_dir=str(args.output),num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch_size,per_device_eval_batch_size=args.batch_size,
        gradient_accumulation_steps=args.gradient_accumulation_steps,learning_rate=args.learning_rate,
        bf16=True,fp16=False,gradient_checkpointing=args.gradient_checkpointing,
        gradient_checkpointing_kwargs={'use_reentrant':False},seed=args.seed,data_seed=args.seed,
        eval_strategy='epoch',save_strategy='epoch',save_total_limit=3,load_best_model_at_end=True,
        metric_for_best_model='external_candidate_recall',greater_is_better=True,
        logging_steps=1,report_to='none',optim='adamw_torch',warmup_steps=0.03,
        dataloader_num_workers=0,remove_unused_columns=False,label_names=['labels'],use_cpu=use_cpu)


def external_validation_rows(corpus):
    rows = [r for r in corpus['validation'] if r['quality']=='unmapped_rule_risk_context']
    # All independently established source/finding sites remain in set recall's
    # denominator, even when no runtime query represents them.
    by_source={}
    for target in corpus['validation_required']:
        by_source.setdefault((target['source_sha256'],target['group_id']),[]).append(target)
    denominator=[dict(query=None,source_sha256=s,group_id=g,required_positive_targets=targets)
                 for (s,g),targets in sorted(by_source.items())]
    return rows+denominator


def make_decision_trainer_class():
    """Import heavyweight libraries only after an explicit non-preflight launch."""
    from transformers import Trainer
    class DecisionTrainer(Trainer):
        def __init__(self,*args,external_evaluator=None,selection_path=None,**kwargs):
            self.external_evaluator=external_evaluator; self.selection_path=selection_path; self.best_external=None
            super().__init__(*args,**kwargs)
            # Our loss is a weighted example mean, independent of the model's
            # whole-vocabulary token-count kwargs. Keep Trainer's GA scaling.
            self.model_accepts_loss_kwargs=False
            self.loss_is_scaled_for_ga=False
        def compute_loss(self,model,inputs,return_outputs=False,num_items_in_batch=None):
            inputs=dict(inputs); decisions=inputs.pop('decisions'); weights=inputs.pop('weights'); inputs.pop('labels',None)
            outputs=model(**inputs)
            loss=constrained_decision_loss(outputs.logits,decisions,weights)
            return (loss,outputs) if return_outputs else loss
        def evaluate(self,eval_dataset=None,ignore_keys=None,metric_key_prefix='eval'):
            metrics=super().evaluate(eval_dataset=eval_dataset,ignore_keys=ignore_keys,metric_key_prefix=metric_key_prefix)
            if self.external_evaluator is None: return metrics
            measured=self.external_evaluator(self.model,self.state.global_step,self.state.epoch)
            metrics[metric_key_prefix+'_external_candidate_recall']=measured['set']['category_compatible_atomic_recall'] or 0.0
            metrics[metric_key_prefix+'_emitted_targets']=measured['distinct_emitted_targets']
            metrics[metric_key_prefix+'_decision_loss']=metrics[metric_key_prefix+'_loss']
            self.log({k:v for k,v in metrics.items() if k not in {metric_key_prefix+'_loss'}})
            return metrics
        def _determine_best_metric(self,metrics,trial):
            candidate=dict(atomic_set_recall=metrics['eval_external_candidate_recall'],
                emitted_targets=metrics['eval_emitted_targets'],decision_loss=metrics['eval_decision_loss'],
                epoch=float(self.state.epoch or 0),global_step=self.state.global_step)
            improved=checkpoint_is_better(candidate,self.best_external)
            if improved:
                self.best_external=candidate; self.state.best_metric=candidate['atomic_set_recall']
                self.state.best_global_step=self.state.global_step
            if self.selection_path:
                atomic_json(self.selection_path,dict(best=self.best_external,last=candidate,improved=improved,
                    criterion='category-compatible atomic set recall, fewer distinct emitted targets, lower decision loss, earlier epoch'))
            return improved
    return DecisionTrainer


def main(argv=None):
    args=parser().parse_args(argv); out=Path(args.output)
    if out.exists() and any(out.iterdir()): raise ValueError('fresh output directory required; no old adapter/checkpoint resume')
    out.mkdir(parents=True,exist_ok=True)
    status=dict(status='pending',started_at=time.time(),global_step=0)
    atomic_json(out/'status.json',status)
    try:
        corpus=load_native_corpus(args.data); require_native_protocol(corpus['manifest'],preprocess_only=args.preprocess_only)
        identity=model_identity(args.model,args.model_provenance)
        if identity['revision']!='488639f1ff808d1d3d0ba301aef8c11461451ec5': raise ValueError('pinned untuned base required')
        if (Path(args.model)/'adapter_config.json').exists(): raise ValueError('base directory contains an adapter')
        from transformers import AutoTokenizer
        tokenizer=AutoTokenizer.from_pretrained(args.model,local_files_only=True)
        validate_tokenizer(tokenizer,args.model,corpus['manifest'])
        if corpus['manifest']['tokenizer']['revision']!=identity['revision']: raise ValueError('base/tokenizer revision mismatch')
        selected={s:[r for r in corpus[s] if args.include_auxiliary or r['quality']=='unmapped_rule_risk_context'] for s in ('train','validation')}
        encoded={s:encode_decision_corpus(selected[s],tokenizer,args.max_length) for s in selected}
        preprocessing={s:dict(queries=len(selected[s]),positive_target_views=len(encoded[s]),
            tokens=sum(len(f['input_ids']) for f in encoded[s]),decision_tokens=sum(len(f['decisions']) for f in encoded[s]),
            max_tokens=max((len(f['input_ids']) for f in encoded[s]),default=0),
            deployable_queries=sum(r['quality']=='unmapped_rule_risk_context' for r in selected[s])) for s in selected}
        run=dict(protocol='neural-anchors-v1',fresh_run_id='neural-native-'+uuid.uuid4().hex,config=vars(args),model=identity,
            manifest_sha256=corpus['manifest_sha256'],data_outputs=corpus['manifest']['outputs'],tokenizer=corpus['manifest']['tokenizer'],
            objective='actual whole-response trie branch constrained CE; balanced public finding and distinct atomic target',
            checkpoint_selection='external category-compatible atomic set recall; ties fewer distinct targets, lower decision loss, earlier epoch',
            fresh_from_untuned_base=True,preprocessing=preprocessing,
            software_versions={p:importlib.metadata.version(p) for p in ('torch','transformers','peft','accelerate','tokenizers','safetensors')},
            implementation={str(p):file_sha256(p) for p in (Path(__file__),Path('contract_evidence/learning/neural_decision_training.py'),
                Path('contract_evidence/runtime/neural_proposal_inference.py'),Path('contract_evidence/collection/neural_target_groups.py'))})
        training=build_training_arguments(args,use_cpu=args.preprocess_only)
        atomic_json(out/'training-arguments.json',training.to_dict());atomic_json(out/'run.json',run);atomic_json(out/'preprocessing.json',preprocessing)
        if args.preprocess_only:
            status.update(status='completed',stage='preprocessing_only',completed_at=time.time(),training_authorized=corpus['manifest']['training_ready'])
            atomic_json(out/'status.json',status);return 0
        if not encoded['train'] or not encoded['validation']: raise ValueError('nonempty external decision train/validation required')
        import torch
        from transformers import AutoModelForCausalLM,TrainerCallback,set_seed
        from peft import LoraConfig,get_peft_model
        from contract_evidence.runtime.neural_proposal_inference import (infer_candidate_proposals,validate_proposal_inventory,score_candidate_proposals)
        from contract_evidence.runtime.neural_anchor_inference import sha256 as inference_sha256
        set_seed(args.seed);status.update(status='running',stage='loading_untuned_base');atomic_json(out/'status.json',status)
        model=AutoModelForCausalLM.from_pretrained(args.model,local_files_only=True,dtype=torch.bfloat16)
        model.config.use_cache=False
        model=get_peft_model(model,LoraConfig(r=args.rank,lora_alpha=args.lora_alpha,lora_dropout=.05,
            target_modules=['q_proj','k_proj','v_proj','o_proj','gate_proj','up_proj','down_proj'],bias='none',task_type='CAUSAL_LM'))
        model.enable_input_require_grads()
        eval_rows=external_validation_rows(corpus); eval_queries=[r['query'] for r in eval_rows if r.get('query')]
        eval_queries=list({q['id']:q for q in eval_queries}.values())
        def evaluate_external(current,step,epoch):
            destination=out/'external-validation'/('step-'+str(step)); destination.mkdir(parents=True,exist_ok=False)
            current.save_pretrained(destination/'adapter',safe_serialization=True)
            files=directory_hashes(destination/'adapter')
            wire_identity=dict(base_revision=identity['revision'],adapter_sha256=inference_sha256(files),run_id=run['fresh_run_id']+'-step-'+str(step))
            was_training=current.training; current.eval()
            try:
                proposals=infer_candidate_proposals(eval_queries,tokenizer,current,wire_identity,target_groups=corpus['target_groups'],
                    max_new_proposals=args.max_new_proposals,batch_size=args.batch_size,max_length=args.max_length)
            finally:
                if was_training: current.train()
            inventory=validate_proposal_inventory(eval_queries,proposals,target_groups=corpus['target_groups'],max_new_proposals=args.max_new_proposals)
            if not inventory['valid']: raise ValueError('external decoder inventory failed: '+str(inventory['issues']))
            measured=score_candidate_proposals(eval_rows,proposals,target_groups=corpus['target_groups'])
            distinct=set()
            for prediction in proposals['predictions']:
                target=json.loads(prediction['raw_response'])
                if target['ast_node_id'] is not None:
                    qid=prediction['query_id']; proof=corpus['target_groups']['queries'][qid]['nodes'][str(target['ast_node_id'])]
                    source_hash=proof['source_ast_binding']['snapshot_id']
                    distinct.add((source_hash,proof['group_id'] if proof.get('eligible') else 'context-ast:'+str(target['ast_node_id'])))
            measured['distinct_emitted_targets']=len(distinct)
            measured['step']=step;measured['epoch']=epoch
            atomic_json(destination/'proposals.json',proposals);atomic_json(destination/'inventory.json',inventory);atomic_json(destination/'metrics.json',measured)
            return measured
        class Progress(TrainerCallback):
            def on_step_end(self,args,state,control,**kwargs):
                status.update(status='running',stage='training',global_step=state.global_step,epoch=state.epoch,updated_at=time.time());atomic_json(out/'status.json',status)
            def on_log(self,args,state,control,logs=None,**kwargs):
                with (out/'progress.jsonl').open('a') as stream: stream.write(json.dumps(dict(step=state.global_step,time=time.time(),metrics=logs),allow_nan=False)+'\n')
        def collate(features):
            padded=pad_decision_features(features,tokenizer.pad_token_id)
            return {key:torch.tensor(value,dtype=torch.long) if key in {'input_ids','attention_mask','labels'} else value for key,value in padded.items()}
        TrainerClass=make_decision_trainer_class()
        trainer=TrainerClass(model=model,args=training,train_dataset=encoded['train'],eval_dataset=encoded['validation'],data_collator=collate,
            processing_class=tokenizer,callbacks=[Progress()],external_evaluator=evaluate_external,selection_path=out/'checkpoint-selection.json')
        result=trainer.train();trainer.save_model(str(out/'adapter'));tokenizer.save_pretrained(out/'adapter');trainer.save_state()
        adapter_identity=dict(protocol='neural-anchors-v1',fresh_run_id=run['fresh_run_id'],base=identity,files=directory_hashes(out/'adapter'),
            fresh_from_untuned_base=True,manifest_sha256=run['manifest_sha256'])
        atomic_json(out/'adapter-identity.json',adapter_identity)
        metrics=dict(train=result.metrics,best_external=trainer.best_external,best_model_checkpoint=trainer.state.best_model_checkpoint)
        atomic_json(out/'metrics.json',metrics)
        status.update(status='completed',stage='training',global_step=trainer.state.global_step,completed_at=time.time(),metrics=metrics)
        atomic_json(out/'status.json',status);return 0
    except BaseException as error:
        status.update(status='failed',error=type(error).__name__+': '+str(error),failed_at=time.time());atomic_json(out/'status.json',status);raise

if __name__=='__main__': raise SystemExit(main())
