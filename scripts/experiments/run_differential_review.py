#!/usr/bin/env python3
"""Run a working diagnosis or a complete differential report from label-free audit inputs."""
import argparse
from importlib.metadata import version
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from contract_evidence.evidence.model import root_diagnosis
from contract_evidence.learning.small_model_training import atomic_json
from scripts.experiments.confirm_ranked_candidates import by_id
from scripts.experiments.run_cluster_audit import digest, read, replay
from scripts.experiments.run_factual_review import generate


def run(args):
    from transformers import AutoTokenizer
    stage=args.stage
    module=root_diagnosis
    if stage=='report':
        from contract_evidence.evidence.model import differential_review as module
    rows=by_id(read(args.input))
    ids=rows.keys()
    materials={i:r['judgment_material'] for i,r in rows.items()}
    indicators={}
    if args.primary:
        primary=by_id(read(args.primary))
        if ids!=primary.keys():
            raise ValueError('Prior diagnosis identifiers differ')
        for i,r in primary.items():
            if r['snapshots']!=[s['snapshot'] for s in materials[i]['sources']]:
                raise ValueError('Primary source mismatch')
            indicators[i]=r['primary']
    flagged=by_id(read(args.ledgers)) if args.ledgers else {}
    supplemental=by_id(read(args.supplement)) if args.supplement else {}
    if (args.ledgers and ids!=flagged.keys()) or (args.supplement and ids!=supplemental.keys()):
        raise ValueError('Different input records')
    local=args.model.resolve(strict=True)
    context=read(local/'config.json')['max_position_embeddings']
    if not 0 < args.max_tokens < context:
        raise ValueError('Invalid output capacity')
    tok=AutoTokenizer.from_pretrained(local,local_files_only=True)
    engine=dict(dtype='auto',seed=42,max_model_len=context,max_num_seqs=16,max_num_batched_tokens=4096,
                gpu_memory_utilization=0.9,enforce_eager=True,enable_prefix_caching=True,generation_config='vllm')
    jobs=[]
    for i,m in materials.items():
        if not m['cards']:
            continue
        extra=supplemental[i]['supplement'] if args.supplement else None
        if stage=='lead':
            req=module.request(m,flagged[i]['cluster_ledger'] if args.ledgers else rows[i].get('cluster_ledger'),extra)
        else:
            req=module.differential_request(m,indicators.get(i),supplement=extra)
        jobs.append(((i,stage),*req,args.max_tokens))
    directory=args.verify_run or args.output
    sources={k:digest(v) for k,v in vars(args).items() if k in ('input','primary','ledgers','supplement') and v}
    manifest=dict(protocol='differential-review-v1',stage=stage,model=str(local),
                  revision=read(local/'verified-manifest.json')['revision'],engine=engine,input_digests=sources,
                  records=len(rows),candidates=sum(len(m['cards']) for m in materials.values()),max_tokens=args.max_tokens,
                  code_sha256={p.name:digest(p) for p in [Path(__file__),Path(module.__file__),
                                                          Path(sys.modules[generate.__module__].__file__)]},
                  versions={p:version(p) for p in ('torch','vllm','transformers')})
    if args.verify_run:
        if manifest!=read(directory/'protocol.json'):
            raise ValueError('Protocol differs from archived run')
        receipts=replay(jobs,tok,directory,stage,context)
    else:
        from vllm import LLM
        directory.mkdir(parents=True,exist_ok=False)
        atomic_json(directory/'protocol.json',manifest)
        model=LLM(model=str(local),**engine) if jobs else None
        receipts=generate(jobs,model,tok,context,directory,stage)
    reports=[]
    for i,m in materials.items():
        r=receipts.get((i,stage))
        error=r['error'] if r else None
        snapshots=[u['snapshot'] for u in m['sources']]
        item=dict(id=i,snapshots=snapshots,primary=indicators.get(i),retained=[],unconfirmed=sorted(m['cards']))
        if r and r['called'] and not error:
            try:
                if stage=='lead':
                    item['primary']=module.parse(r['raw'],m)
                    item['retained']=[item['primary']['family']] if item['primary'] else []
                    item['unconfirmed']=sorted(set(m['cards'])-set(item['retained']))
                else:
                    extra=supplemental[i]['supplement'] if args.supplement else None
                    item.update(module.parse_differential(r['raw'],m,indicators.get(i),supplement=extra))
            except ValueError as exc:
                error=str(exc)
        item['error']=error
        reports.append(item)
    if args.verify_run:
        if reports!=read(directory/'reports.json'):
            raise ValueError('Reconstructed report differs')
    else:
        atomic_json(directory/'reports.json',reports)
    print(f"{len(rows)} contracts, {sum(r['called'] for r in receipts.values())} actual calls, "
          f"{sum(bool(r['error']) for r in reports)} errors",flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage',choices=['lead','report'],required=True)
    parser.add_argument('--input',type=Path,required=True)
    parser.add_argument('--ledgers',type=Path)
    parser.add_argument('--supplement',type=Path)
    parser.add_argument('--primary',type=Path)
    parser.add_argument('--model',type=Path,required=True)
    parser.add_argument('--max-tokens',type=int,required=True)
    result=parser.add_mutually_exclusive_group(required=True)
    result.add_argument('--output',type=Path)
    result.add_argument('--verify-run',type=Path)
    run(parser.parse_args())
