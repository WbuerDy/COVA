#!/usr/bin/env python3
"""Local, resumable bf16 LoRA SFT. Test rows are never opened here."""
import argparse
import importlib.metadata
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts import script_sources
from contract_evidence.common.paths import PROJECT_ROOT, package_sources
from contract_evidence.learning.small_model_training import (atomic_json, encode_training_row, file_sha256,
    load_training_corpus, pad_features, validate_tokenizer)


def parser():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data',default='datasets/small-model-public-500-v2')
    p.add_argument('--model',default='.models/Qwen2.5-Coder-3B-Instruct')
    p.add_argument('--model-provenance',default='work/small-model-candidates-20261112/model-provenance.json')
    p.add_argument('--output',required=True)
    p.add_argument('--epochs',type=float,default=3)
    p.add_argument('--batch-size',type=int,default=4)
    p.add_argument('--gradient-accumulation-steps',type=int,default=2)
    p.add_argument('--max-length',type=int,default=4096)
    p.add_argument('--learning-rate',type=float,default=1e-4)
    p.add_argument('--rank',type=int,default=16)
    p.add_argument('--lora-alpha',type=int,default=32)
    p.add_argument('--seed',type=int,default=42)
    p.add_argument('--save-steps',type=int,default=50)
    p.add_argument('--gradient-checkpointing',action=argparse.BooleanOptionalAction,default=True)
    p.add_argument('--resume-from-checkpoint')
    p.add_argument('--preprocess-only',action='store_true',help='CPU tokenizer/manifest validation, no model load')
    return p


def model_identity(model_path, provenance_path):
    provenance=json.loads(Path(provenance_path).read_text(encoding='utf-8'))
    revision=provenance.get('revision','')
    if len(revision)!=40 or any(c not in '0123456789abcdef' for c in revision):
        raise ValueError('Expected immutable 40-character base revision')
    files={}
    for name,details in sorted(provenance['files'].items()):
        actual=file_sha256(Path(model_path)/name)
        if actual != details['sha256']:
            raise ValueError(f'Base model file hash mismatch: {name}')
        files[name]=actual
    if not any(name.endswith('.safetensors') for name in files):
        raise ValueError('Base provenance must include model weight hashes')
    return dict(base_model=provenance['repo_id'],revision=revision,base_files=files,
                provenance_sha256=file_sha256(provenance_path),local_path=str(Path(model_path).resolve()))


def build_training_arguments(args, *, use_cpu=False):
    """Construct every production kwarg before model load; 5.19 uses fractional warmup_steps."""
    from transformers import TrainingArguments
    return TrainingArguments(output_dir=str(args.output),num_train_epochs=args.epochs,
            per_device_train_batch_size=args.batch_size,per_device_eval_batch_size=args.batch_size,
            gradient_accumulation_steps=args.gradient_accumulation_steps,learning_rate=args.learning_rate,
            bf16=True,fp16=False,gradient_checkpointing=args.gradient_checkpointing,
            gradient_checkpointing_kwargs={'use_reentrant':False},seed=args.seed,data_seed=args.seed,
            eval_strategy='epoch',save_strategy='steps',save_steps=args.save_steps,save_total_limit=3,
            logging_steps=1,report_to='none',optim='adamw_torch',warmup_steps=0.03,
            dataloader_num_workers=0,remove_unused_columns=False,use_cpu=use_cpu)


def main(argv=None):
    args=parser().parse_args(argv)
    out=Path(args.output)
    config=vars(args).copy()
    resume=bool(args.resume_from_checkpoint)
    corpus=identity=None
    if resume:
        checkpoint=Path(args.resume_from_checkpoint).resolve()
        if not checkpoint.is_dir() or checkpoint.parent != out.resolve():
            raise ValueError('Resume checkpoint must be an existing direct child of original output')
        original=json.loads((out/'run.json').read_text(encoding='utf-8'))
        original_config=original['config']
        differences=[key for key in sorted(set(config)|set(original_config))
                     if key not in ('output','resume_from_checkpoint') and config.get(key)!=original_config.get(key)]
        if differences:
            raise ValueError('resume configuration mismatch: '+', '.join(differences))
        # All identity checks precede every write, including status and attempt history.
        corpus=load_training_corpus(args.data)
        identity=model_identity(args.model,args.model_provenance)
        if original['manifest_sha256']!=corpus['manifest_sha256'] or original['data_outputs']!={s:corpus['manifest']['outputs'][s] for s in ('train','validation')}:
            raise ValueError('resume data fingerprint mismatch')
        if any(original['model'].get(key)!=identity.get(key) for key in ('base_model','revision','base_files','provenance_sha256')):
            raise ValueError('resume model fingerprint mismatch')
    elif out.exists() and any(out.iterdir()):
        raise ValueError('Nonempty output requires explicit resume or a new output directory')
    out.mkdir(parents=True,exist_ok=True)
    metadata_out=out
    if resume:
        metadata_out=out/'attempts'/str(time.time_ns())
        metadata_out.mkdir(parents=True)
        if (out/'status.json').exists():
            atomic_json(metadata_out/'previous-status.json',json.loads((out/'status.json').read_text(encoding='utf-8')))
    atomic_json(metadata_out/'config.json',config)
    status=dict(status='pending',started_at=time.time(),global_step=0,
                attempt_metadata=str(metadata_out),resume_from_checkpoint=args.resume_from_checkpoint)
    atomic_json(out/'status.json',status)
    try:
        training=build_training_arguments(args,use_cpu=args.preprocess_only)
        atomic_json(metadata_out/'training-arguments.json',training.to_dict())
        corpus=corpus or load_training_corpus(args.data)
        identity=identity or model_identity(args.model,args.model_provenance)
        from transformers import AutoTokenizer
        tokenizer=AutoTokenizer.from_pretrained(args.model,local_files_only=True)
        validate_tokenizer(tokenizer,args.model,corpus['manifest'])
        if corpus['manifest']['tokenizer'].get('revision') != identity['revision']:
            raise ValueError('Corpus tokenizer revision differs from base model')
        encoded={}
        preprocessing={}
        for split in ('train','validation'):
            encoded[split]=[]
            rejected=[]
            for row in corpus[split]:
                try:
                    encoded[split].append(encode_training_row(row,tokenizer,args.max_length))
                except ValueError as exc:
                    if not str(exc).startswith('overlength'):
                        raise ValueError(f'{split} row {row.get("id")}: {exc}') from exc
                    rejected.append(dict(id=row['id'],reason=str(exc)))
            if not encoded[split]:
                raise ValueError(f'No usable {split} rows')
            preprocessing[split]=dict(input_rows=len(corpus[split]),accepted_rows=len(encoded[split]),rejected=rejected,
                tokens=sum(len(r['input_ids']) for r in encoded[split]),
                supervised_tokens=sum(sum(t!=-100 for t in r['labels']) for r in encoded[split]))
        atomic_json(metadata_out/'preprocessing.json',preprocessing)
        versions={package:importlib.metadata.version(package) for package in ('torch','transformers','peft','accelerate','tokenizers','safetensors')}
        run=dict(config=config,model=identity,manifest_sha256=corpus['manifest_sha256'],
            data_outputs={s:corpus['manifest']['outputs'][s] for s in ('train','validation')},
            tokenizer=corpus['manifest']['tokenizer'],software_versions=versions,
            implementation={str(p):file_sha256(p) for p in [*package_sources(), *script_sources(), Path(__file__),PROJECT_ROOT / 'contract_evidence/learning/small_model_training.py',PROJECT_ROOT / 'contract_evidence/learning/small_model_schema.py']},
            preprocessing=preprocessing,limitations=corpus['manifest'].get('limitations',[]))
        atomic_json(metadata_out/'run.json',run)
        if args.preprocess_only:
            status.update(status='completed',stage='preprocessing_only',completed_at=time.time())
            atomic_json(out/'status.json',status)
            return 0
        import torch
        from transformers import AutoModelForCausalLM, Trainer, TrainerCallback, TrainingArguments, set_seed
        from peft import LoraConfig, get_peft_model
        set_seed(args.seed)
        status.update(status='running',stage='model_loading')
        atomic_json(out/'status.json',status)
        model=AutoModelForCausalLM.from_pretrained(args.model,local_files_only=True,dtype=torch.bfloat16)
        model.config.use_cache=False
        model=get_peft_model(model,LoraConfig(r=args.rank,lora_alpha=args.lora_alpha,lora_dropout=0.05,
            target_modules=['q_proj','k_proj','v_proj','o_proj','gate_proj','up_proj','down_proj'],
            bias='none',task_type='CAUSAL_LM'))
        model.enable_input_require_grads()
        run['parameters']=dict(trainable=sum(p.numel() for p in model.parameters() if p.requires_grad),
                               total=sum(p.numel() for p in model.parameters()))
        atomic_json(metadata_out/'run.json',run)
        class Progress(TrainerCallback):
            def on_step_end(self,args,state,control,**kwargs):
                status.update(status='running',stage='training',global_step=state.global_step,
                    max_steps=state.max_steps,epoch=state.epoch,updated_at=time.time())
                atomic_json(out/'status.json',status)
            def on_log(self,args,state,control,logs=None,**kwargs):
                with (out/'progress.jsonl').open('a',encoding='utf-8') as stream:
                    stream.write(json.dumps(dict(step=state.global_step,time=time.time(),metrics=logs),allow_nan=False)+'\n')
        def collate(features):
            return {key:torch.tensor(value,dtype=torch.long) for key,value in pad_features(features,tokenizer.pad_token_id).items()}
        trainer=Trainer(model=model,args=training,train_dataset=encoded['train'],eval_dataset=encoded['validation'],
                        data_collator=collate,processing_class=tokenizer,callbacks=[Progress()])
        result=trainer.train(resume_from_checkpoint=args.resume_from_checkpoint)
        trainer.save_model(str(out/'adapter'))
        tokenizer.save_pretrained(out/'adapter')
        trainer.save_state()
        metrics=dict(train=result.metrics,validation=trainer.evaluate())
        atomic_json(out/'metrics.json',metrics)
        from contract_evidence.learning.small_model_training import directory_hashes
        atomic_json(out/'adapter-identity.json',dict(base=identity,files=directory_hashes(out/'adapter')))
        status.update(status='completed',stage='training',global_step=trainer.state.global_step,
                      completed_at=time.time(),metrics=metrics)
        atomic_json(out/'status.json',status)
        return 0
    except BaseException as exc:
        status.update(status='failed',error=f'{type(exc).__name__}: {exc}',failed_at=time.time())
        atomic_json(out/'status.json',status)
        raise


if __name__=='__main__':
    raise SystemExit(main())
