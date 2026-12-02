#!/usr/bin/env python3
"""Build a fresh public AST-pointer corpus from unchanged original external code."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from contract_evidence.data.neural_anchor_corpus import (AdmissionGate,assemble,compiler_inventory,
    group_sources,prior_holdouts,read_public_entries)
from contract_evidence.data.small_model_data import local_tokenizer_identity
from contract_evidence.learning.small_model_training import atomic_json,file_sha256,sha256


_GATE=None

def _gate_init(root,index):
    global _GATE
    _GATE=AdmissionGate(root,index)

def _gate_match(item):
    key,source=item
    return key,_GATE.matches(source)

def parallel_exclusions(entries,root,index,output,workers):
    from concurrent.futures import ProcessPoolExecutor,as_completed
    path=Path(output)/'frozen-exclusion-hits.json'
    hits=json.loads(path.read_text()) if path.exists() else {}
    sources={sha256(e['source']):e['source'] for e in entries}
    missing=[(h,s) for h,s in sources.items() if h not in hits]
    print(json.dumps(dict(stage='parallel_exclusion_checks',unique_sources=len(sources),cached=len(hits),pending=len(missing),workers=workers)),flush=True)
    if missing:
        with ProcessPoolExecutor(max_workers=workers,initializer=_gate_init,initargs=(root,index)) as pool:
            futures=[pool.submit(_gate_match,item) for item in missing]
            for done,future in enumerate(as_completed(futures),1):
                key,matches=future.result();hits[key]=matches
                if done%50==0 or done==len(missing):
                    atomic_json(path,hits)
                    print(json.dumps(dict(stage='parallel_exclusion_progress',completed=done,total=len(missing))),flush=True)
    return hits


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',default='datasets/neural-anchors-public-20261117-v2')
    p.add_argument('--sft',default='datasets/external/Smart-LLaMA-DPO')
    p.add_argument('--forge',default='datasets/small-model-forge-v2')
    p.add_argument('--swc-inventory',default='work/neural-candidates-20261117/swc-feasibility-inventory.json')
    p.add_argument('--exclusion-index',default='work/public-evidence-rl-20261115/exclusion-index-elsa.sqlite')
    p.add_argument('--tokenizer',default='.models/Qwen2.5-Coder-3B-Instruct')
    p.add_argument('--tokenizer-revision',default='488639f1ff808d1d3d0ba301aef8c11461451ec5')
    p.add_argument('--max-length',type=int,default=3072)
    p.add_argument('--workers',type=int,default=16)
    p.add_argument('--resume-build',action='store_true',help='Continue only this new corpus CPU build using frozen group assignments/cache')
    args=p.parse_args(argv);root=Path(__file__).resolve().parents[2];out=Path(args.output)
    if out.exists() and any(out.iterdir()) and not args.resume_build:raise ValueError('new empty corpus output required')
    if args.resume_build and (out/'manifest.json').exists():raise ValueError('completed corpus is immutable; choose new output')
    out.mkdir(parents=True,exist_ok=True)
    from transformers import AutoTokenizer
    tokenizer=AutoTokenizer.from_pretrained(args.tokenizer,local_files_only=True)
    identity=local_tokenizer_identity(tokenizer,args.tokenizer,args.tokenizer_revision)
    entries=read_public_entries(root,args.swc_inventory,args.sft,args.forge)
    print(json.dumps(dict(stage='loaded_original_public_sources',entries=len(entries))),flush=True)
    if not 1<=args.workers<=32:raise ValueError('CPU workers must be between1and32')
    previous=[root/'datasets/small-model-public-500-v1',root/'datasets/small-model-public-500-v2']
    holds=prior_holdouts(previous)
    if args.resume_build and (out/'frozen-groups.json').exists():
        state=json.loads((out/'frozen-groups.json').read_text())
        if state['source_hashes']!=[__import__('hashlib').sha256(e['source'].encode()).hexdigest() for e in entries]:raise ValueError('frozen grouping source mismatch')
        groups=state['groups']
    else:
        hits=parallel_exclusions(entries,root,args.exclusion_index,out,args.workers)
        groups=group_sources(entries,lambda source:hits[sha256(source)],holds,progress=lambda value:print(json.dumps(value),flush=True))
        atomic_json(out/'frozen-groups.json',dict(groups=groups,source_hashes=[__import__('hashlib').sha256(e['source'].encode()).hexdigest() for e in entries]))
    atomic_json(out/'admission.json',dict(entries=len(entries),groups=len({g['group_id'] for g in groups}),excluded_entries=sum(g['excluded'] for g in groups),preserved_holdout_sources=len(holds)))
    print(json.dumps(dict(stage='source_project_clone_groups_frozen',excluded=sum(g['excluded'] for g in groups))),flush=True)
    manifest=assemble(entries,groups,out,compiler_inventory(root/'.local-runtime/solcx'),tokenizer,identity,args.max_length)
    manifest['inputs']={str(path):file_sha256(path) for path in [Path(args.swc_inventory),root/'datasets/elsa-exclusion-scope.json',Path(args.exclusion_index),root/'datasets/external/Smart-LLaMA-DPO/acquisition.json',root/'datasets/external/SWC-registry-neural-20261117/acquisition.json',*[p/'manifest.json' for p in previous if (p/'manifest.json').exists()]]}
    manifest['implementation']={str(path):file_sha256(path) for path in [Path(__file__),root/'contract_evidence/data/neural_anchor_corpus.py',root/'contract_evidence/learning/neural_anchor_schema.py']}
    atomic_json(out/'manifest.json',manifest)
    print(json.dumps(manifest,indent=2,sort_keys=True));return 0

if __name__=='__main__':raise SystemExit(main())
