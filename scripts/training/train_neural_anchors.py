#!/usr/bin/env python3
"""Fresh bf16 LoRA AST-pointer SFT; opens only external train/validation rows."""
import argparse
import importlib.metadata
import json
from pathlib import Path
import sys
import time
import uuid
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from contract_evidence.learning.neural_anchor_schema import encode_anchor_training_row
from contract_evidence.learning.small_model_training import (atomic_json,directory_hashes,file_sha256,
    load_training_corpus,pad_features,validate_tokenizer)
from scripts.training.train_small_candidate import model_identity


def parser():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data',default='datasets/neural-anchors-public-20261117-v2')
    p.add_argument('--model',default='.models/Qwen2.5-Coder-3B-Instruct')
    p.add_argument('--model-provenance',default='work/small-model-candidates-20261112/model-provenance.json')
    p.add_argument('--output',required=True)
    p.add_argument('--epochs',type=float,default=3)
    p.add_argument('--batch-size',type=int,default=2)
    p.add_argument('--gradient-accumulation-steps',type=int,default=4)
    p.add_argument('--max-length',type=int,default=3072)
    p.add_argument('--learning-rate',type=float,default=1e-4)
    p.add_argument('--rank',type=int,default=16)
    p.add_argument('--lora-alpha',type=int,default=32)
    p.add_argument('--seed',type=int,default=42)
    p.add_argument('--gradient-checkpointing',action=argparse.BooleanOptionalAction,default=True)
    p.add_argument('--preprocess-only',action='store_true')
    return p


def require_fresh_protocol(corpus):
    if corpus['manifest'].get('protocol')!='neural-anchors-v1':raise ValueError('fresh neural anchor corpus protocol required')
    if corpus['manifest'].get('compiler_binding_schema')!='primary-source-v2':raise ValueError('primary-source-v2 compiler binding required; superseded v1 is not trainable')


def build_training_arguments(args,*,use_cpu=False):
    from transformers import TrainingArguments
    return TrainingArguments(output_dir=str(args.output),num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch_size,per_device_eval_batch_size=args.batch_size,
        gradient_accumulation_steps=args.gradient_accumulation_steps,learning_rate=args.learning_rate,
        bf16=True,fp16=False,gradient_checkpointing=args.gradient_checkpointing,
        gradient_checkpointing_kwargs={'use_reentrant':False},seed=args.seed,data_seed=args.seed,
        eval_strategy='epoch',save_strategy='epoch',save_total_limit=3,load_best_model_at_end=True,
        metric_for_best_model='eval_loss',greater_is_better=False,
        logging_steps=1,report_to='none',optim='adamw_torch',warmup_steps=0.03,
        dataloader_num_workers=0,remove_unused_columns=False,use_cpu=use_cpu)


def score_validation_predictions(rows,predictions):
    """All external validation rows remain in the metric denominator."""
    by_id={p['query_id']:p for p in predictions};exact=category=pointer=covered=0
    for row in rows:
        prediction=by_id.get(row['query']['id'])
        if prediction is None:continue
        try:value=json.loads(prediction['raw_response'])
        except (ValueError,KeyError):continue
        covered+=1;target=row['target']
        exact+=value==target
        category+=value.get('swc_id')==target['swc_id']
        pointer+=type(value.get('ast_node_id')) is type(target['ast_node_id']) and value.get('ast_node_id')==target['ast_node_id']
    total=len(rows)
    return dict(rows=total,generated=covered,missing_or_rejected=total-covered,
        exact_pair_correct=exact,category_correct=category,pointer_correct=pointer,
        exact_pair_accuracy=exact/total if total else None,
        category_accuracy=category/total if total else None,pointer_accuracy=pointer/total if total else None,
        denominator='all external validation rows; weak public hypotheses, not exploitability gold')


def main(argv=None):
    args=parser().parse_args(argv);out=Path(args.output)
    if out.exists() and any(out.iterdir()):raise ValueError('fresh output directory required; old adapters/checkpoints cannot initialize this run')
    out.mkdir(parents=True,exist_ok=True);status=dict(status='pending',started_at=time.time(),global_step=0)
    atomic_json(out/'status.json',status)
    try:
        corpus=load_training_corpus(args.data);require_fresh_protocol(corpus)
        identity=model_identity(args.model,args.model_provenance)
        if identity['revision']!='488639f1ff808d1d3d0ba301aef8c11461451ec5':raise ValueError('expected pinned Qwen3B base revision')
        if (Path(args.model)/'adapter_config.json').exists():raise ValueError('base directory contains adapter')
        from transformers import AutoTokenizer
        tokenizer=AutoTokenizer.from_pretrained(args.model,local_files_only=True)
        validate_tokenizer(tokenizer,args.model,corpus['manifest'])
        if corpus['manifest']['tokenizer']['revision']!=identity['revision']:raise ValueError('corpus/base tokenizer revision mismatch')
        training=build_training_arguments(args,use_cpu=args.preprocess_only)
        atomic_json(out/'training-arguments.json',training.to_dict())
        encoded={};preprocessing={}
        for split in ('train','validation'):
            encoded[split]=[encode_anchor_training_row(row,tokenizer,args.max_length) for row in corpus[split]]
            preprocessing[split]=dict(rows=len(encoded[split]),tokens=sum(len(r['input_ids']) for r in encoded[split]),supervised_tokens=sum(sum(x!=-100 for x in r['labels']) for r in encoded[split]),max_tokens=max(len(r['input_ids']) for r in encoded[split]))
        run=dict(protocol='neural-anchors-v1',fresh_run_id='neural-anchors-'+uuid.uuid4().hex,config=vars(args),model=identity,manifest_sha256=corpus['manifest_sha256'],data_outputs={s:corpus['manifest']['outputs'][s] for s in ('train','validation')},tokenizer=corpus['manifest']['tokenizer'],software_versions={p:importlib.metadata.version(p) for p in ('torch','transformers','peft','accelerate','tokenizers','safetensors')},preprocessing=preprocessing,implementation={str(p):file_sha256(p) for p in [Path(__file__),Path('contract_evidence/data/neural_anchor_corpus.py'),Path('contract_evidence/learning/neural_anchor_schema.py')]},fresh_from_untuned_base=True,checkpoint_selection='minimum external validation loss only')
        atomic_json(out/'run.json',run);atomic_json(out/'preprocessing.json',preprocessing)
        if args.preprocess_only:
            status.update(status='completed',stage='preprocessing_only',completed_at=time.time());atomic_json(out/'status.json',status);return 0
        import torch
        from transformers import AutoModelForCausalLM,Trainer,TrainerCallback,set_seed
        from peft import LoraConfig,get_peft_model
        set_seed(args.seed);status.update(status='running',stage='loading_base');atomic_json(out/'status.json',status)
        model=AutoModelForCausalLM.from_pretrained(args.model,local_files_only=True,dtype=torch.bfloat16)
        model.config.use_cache=False
        model=get_peft_model(model,LoraConfig(r=args.rank,lora_alpha=args.lora_alpha,lora_dropout=0.05,target_modules=['q_proj','k_proj','v_proj','o_proj','gate_proj','up_proj','down_proj'],bias='none',task_type='CAUSAL_LM'))
        model.enable_input_require_grads()
        run['parameters']=dict(trainable=sum(p.numel() for p in model.parameters() if p.requires_grad),total=sum(p.numel() for p in model.parameters()))
        atomic_json(out/'run.json',run)
        class Progress(TrainerCallback):
            def on_step_end(self,args,state,control,**kwargs):
                status.update(status='running',stage='training',global_step=state.global_step,max_steps=state.max_steps,epoch=state.epoch,updated_at=time.time());atomic_json(out/'status.json',status)
            def on_log(self,args,state,control,logs=None,**kwargs):
                with (out/'progress.jsonl').open('a') as stream:stream.write(json.dumps(dict(step=state.global_step,time=time.time(),metrics=logs),allow_nan=False)+'\n')
        def collate(features):return {key:torch.tensor(value,dtype=torch.long) for key,value in pad_features(features,tokenizer.pad_token_id).items()}
        trainer=Trainer(model=model,args=training,train_dataset=encoded['train'],eval_dataset=encoded['validation'],data_collator=collate,processing_class=tokenizer,callbacks=[Progress()])
        result=trainer.train();trainer.save_model(str(out/'adapter'));tokenizer.save_pretrained(out/'adapter');trainer.save_state()
        metrics=dict(train=result.metrics,validation=trainer.evaluate(),best_model_checkpoint=trainer.state.best_model_checkpoint,best_metric=trainer.state.best_metric)
        atomic_json(out/'metrics.json',metrics)
        adapter_identity=dict(protocol='neural-anchors-v1',fresh_run_id=run['fresh_run_id'],base=identity,files=directory_hashes(out/'adapter'),fresh_from_untuned_base=True,manifest_sha256=run['manifest_sha256'])
        atomic_json(out/'adapter-identity.json',adapter_identity)
        from contract_evidence.runtime.neural_anchor_inference import infer_queries,sha256 as inference_sha256
        model.eval()
        inference_identity=dict(base_revision=identity['revision'],adapter_sha256=inference_sha256(adapter_identity['files']),run_id=run['fresh_run_id']+'-external-validation')
        validation=infer_queries([row['query'] for row in corpus['validation']],tokenizer,model,inference_identity,batch_size=args.batch_size,max_length=args.max_length)
        atomic_json(out/'external-validation-predictions.json',validation)
        metrics['external_validation_pointer']=score_validation_predictions(corpus['validation'],validation['predictions'])
        atomic_json(out/'metrics.json',metrics)
        status.update(status='completed',stage='training',global_step=trainer.state.global_step,completed_at=time.time(),metrics=metrics);atomic_json(out/'status.json',status);return 0
    except BaseException as error:
        status.update(status='failed',error=f'{type(error).__name__}: {error}',failed_at=time.time());atomic_json(out/'status.json',status);raise

if __name__=='__main__':raise SystemExit(main())
