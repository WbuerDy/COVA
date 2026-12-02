#!/usr/bin/env python3
"""Run an explicit offline-small-candidate / evidence-verifier collaboration."""
import argparse
import copy
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from contract_evidence.common.schema import strict_json
from contract_evidence.learning.small_model_training import atomic_json, file_sha256, directory_hashes


def parser():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--record',required=True,help='Ordinary complete source record JSON with static evidence retained')
    p.add_argument('--prediction',required=True,help='Single-record full_record prediction artifact')
    p.add_argument('--small-model',default='.models/Qwen2.5-Coder-3B-Instruct')
    p.add_argument('--small-model-provenance',default='work/small-model-candidates-20261112/model-provenance.json')
    p.add_argument('--adapter',help='Exact local adapter directory; required for a tuned artifact')
    p.add_argument('--model',required=True,help='Exact verifier API model ID')
    p.add_argument('--tokenizer',required=True,help='Exact local verifier tokenizer directory')
    p.add_argument('--api-base',required=True)
    p.add_argument('--output',required=True)
    p.add_argument('--labels',help='Optional label definitions JSON')
    p.add_argument('--total-budget',type=int,default=1048576,help='Combined actual candidate + verifier token cap')
    p.add_argument('--context-window',type=int,default=98304)
    p.add_argument('--max-output-tokens',type=int,default=4096)
    p.add_argument('--max-small-candidates',type=int,default=16)
    p.add_argument('--max-supplement-rounds',type=int,default=2)
    p.add_argument('--timeout',type=float,default=1200)
    p.add_argument('--temperature',type=float,default=0)
    p.add_argument('--candidate-discovery',choices=['source_patterns_v1'])
    p.add_argument('--execution-steps',action=argparse.BooleanOptionalAction,default=True)
    p.add_argument('--reasoning-method',choices=['grounded_evidence_v2','staged_evidence_v1','none'],default='grounded_evidence_v2')
    p.add_argument('--full-report',action=argparse.BooleanOptionalAction,default=True)
    p.add_argument('--input-encoding',choices=['shared_structures_v1','none'],default='shared_structures_v1')
    p.add_argument('--compact-output',action=argparse.BooleanOptionalAction,default=False)
    p.add_argument('--thinking-token-budget',type=int)
    p.add_argument('--dry-run',action='store_true',help='Validate artifact and prepare verifier; make no verifier call')
    return p


def local_identity(args, artifact):
    from scripts.training.train_small_candidate import model_identity
    actual=model_identity(args.small_model,args.small_model_provenance)
    stored=artifact['model']
    for key in ('base_model','revision','base_files','provenance_sha256'):
        if actual[key]!=stored.get(key):
            raise ValueError('Local small model identity differs: '+key)
    for name,expected in stored.get('tokenizer_files',{}).items():
        path=Path(args.small_model)/name
        if Path(name).is_absolute() or '..' in Path(name).parts or file_sha256(path)!=expected or actual['base_files'].get(name)!=expected:
            raise ValueError('Local small tokenizer hash differs')
    if stored.get('adapter_files'):
        if not args.adapter or directory_hashes(args.adapter)!=stored['adapter_files']:
            raise ValueError('Exact local tuned adapter hashes required')
        binding=strict_json((Path(args.adapter).parent/'adapter-identity.json').read_text())
        if (binding['files']!=stored['adapter_files'] or binding['base']['revision']!=actual['revision'] or
                binding['base']['base_files']!=actual['base_files']):
            raise ValueError('Local adapter/base binding differs')
    elif args.adapter:
        raise ValueError('Adapter supplied for base-only prediction artifact')
    return copy.deepcopy(stored)


def main(argv=None):
    args=parser().parse_args(argv)
    output=Path(args.output)
    if output.exists():
        raise ValueError('Refusing to overwrite collaboration output; choose a fresh path')
    status_path=output.with_suffix(output.suffix+'.status.json')
    if status_path.exists():
        raise ValueError('Refusing to overwrite collaboration status; choose a fresh path')
    atomic_json(status_path,dict(status='pending',config=vars(args)))
    try:
        record=strict_json(Path(args.record).read_text(encoding='utf-8'))
        artifact=strict_json(Path(args.prediction).read_text(encoding='utf-8'))
        identity=local_identity(args,artifact)
        from transformers import AutoTokenizer
        from contract_evidence.runtime.budget import LocalTokenizer
        from contract_evidence.runtime.small_model_candidates import analyze_small_large
        small=AutoTokenizer.from_pretrained(args.small_model,local_files_only=True,trust_remote_code=False)
        verifier=LocalTokenizer(args.tokenizer)
        labels=strict_json(Path(args.labels).read_text()) if args.labels else None
        def progress(result):
            atomic_json(output,result)
            atomic_json(status_path,dict(status='running',usage=result['usage'],config=vars(args)))
        result=analyze_small_large(record,artifact,small_tokenizer=small,tokenizer=verifier,
            expected_small_model=identity,model=args.model,api_base=args.api_base,labels=labels,
            total_budget=args.total_budget,max_small_candidates=args.max_small_candidates,
            context_window=args.context_window,max_output_tokens=args.max_output_tokens,timeout=args.timeout,
            max_supplement_rounds=args.max_supplement_rounds,temperature=args.temperature,
            candidate_discovery=args.candidate_discovery,execution_steps=args.execution_steps,
            reasoning_method=None if args.reasoning_method=='none' else args.reasoning_method,
            input_encoding=None if args.input_encoding=='none' else args.input_encoding,
            compact_output=args.compact_output,full_report=args.full_report,
            thinking_token_budget=args.thinking_token_budget,dry_run=args.dry_run,on_progress=progress)
        result['input_files']=dict(record_sha256=file_sha256(args.record),prediction_sha256=file_sha256(args.prediction))
        atomic_json(output,result)
        atomic_json(status_path,dict(status=result['status'],usage=result['usage'],config=vars(args)))
        return 0 if result['status'] in ('ok','prepared','incomplete') else 1
    except Exception as exc:
        status=dict(status='failed',error=f'{type(exc).__name__}: {exc}',config=vars(args))
        if output.exists():
            # The last durable pending verifier ledger retains uncertain attempts.
            status['usage']=strict_json(output.read_text())['usage']
        atomic_json(status_path,status)
        raise


if __name__=='__main__':sys.exit(main())
