#!/usr/bin/env python3
"""Independently verify each proposed family and retain the source of each witness."""
import argparse
from hashlib import sha256
from importlib.metadata import version as installed_version
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from contract_evidence.evidence.model import candidate_verification as verifier
from contract_evidence.learning.small_model_training import atomic_json
from scripts.experiments.confirm_ranked_candidates import by_id
from scripts.experiments.run_cluster_audit import read, digest, replay
from scripts.experiments.run_factual_review import generate

_PHASE='verification'


def _observations(material, refs):
    units={u['file']:u for u in material['sources']}
    notes=[]
    for ref in refs:
        unit=units.get(ref['file'])
        line=ref['line']
        if (not unit or unit['snapshot']!=ref['snapshot'] or type(line) is not int or
                str(line) not in unit['lines'] or unit['lines'][str(line)]!=ref['quote']):
            raise ValueError('Proposed citation does not match this source')
        explanation=ref.get('claim')
        if not explanation:
            explanation='Reported location. Analyzer: '+str(ref.get('tool') or 'unspecified')+'. Rule: '+str(ref.get('rule') or 'unspecified')+'.'
        notes.append(dict(operation=line,observation=explanation,origin=ref['origin']))
    return notes


def _tasks(args):
    proposals_file = args.proposals/'reports.json' if args.proposals.is_dir() else args.proposals
    rows=by_id(read(args.input))
    old=by_id(read(proposals_file))
    ledgers=by_id(read(args.ledgers)) if args.ledgers else None
    if rows.keys()!=old.keys() or (ledgers is not None and ledgers.keys()!=rows.keys()):
        raise ValueError('Different contract identifiers in verification inputs')
    jobs,records={},{}
    for cid,row in rows.items():
        material=row['judgment_material']
        ledger=ledgers[cid]['cluster_ledger'] if ledgers is not None else row.get('cluster_ledger')
        previous=old[cid]
        snapshots=[u['snapshot'] for u in material['sources']]
        if previous['snapshots']!=snapshots:
            raise ValueError('Proposals are from different source snapshots')
        proposed=previous['retained']
        if not isinstance(proposed,list) or len(set(proposed))!=len(proposed) or not set(proposed)<=material['cards'].keys():
            raise ValueError('Invalid proposal inventory')
        records[cid]=dict(id=cid,snapshots=snapshots,before=list(proposed),retained=[],pending=[],refuted=[],
                          native=[],source=[],attestations={})
        for family in proposed:
            refs=previous['findings'][family]['citations']
            notes=_observations(material,refs)
            messages,schema=verifier.request(material,family,ledger,notes)
            jobs[cid,family]=dict(material=material,ledger=ledger,notes=notes,messages=messages,schema=schema)
    return jobs,records,proposals_file


def _request_digest(job):
    # JSON property order controls the output grammar. Preserve it when binding schemas.
    wire=json.dumps([job['messages'],job['schema']],ensure_ascii=False,separators=(',',':')).encode()
    return sha256(wire).hexdigest()


def run(args):
    from transformers import AutoTokenizer
    tasks,reports,proposals_file=_tasks(args)
    model_dir=args.model.resolve(strict=True)
    context=read(model_dir/'config.json')['max_position_embeddings']
    if not 0<args.max_tokens<context:
        raise ValueError('Output capacity must fit this model')
    engine=dict(dtype='auto',seed=42,max_model_len=context,max_num_seqs=16,max_num_batched_tokens=4096,
                gpu_memory_utilization=0.9,enforce_eager=True,enable_prefix_caching=True,generation_config='vllm')
    tokenizer=AutoTokenizer.from_pretrained(model_dir,local_files_only=True)
    jobs=[(key,t['messages'],t['schema'],args.max_tokens) for key,t in tasks.items()]
    request_index=[dict(id=key[0],family=key[1],request_sha256=_request_digest(t)) for key,t in tasks.items()]
    dependencies=[Path(__file__),Path(verifier.__file__),Path(verifier.cluster_audit.__file__),
                  Path(verifier.factual_review.__file__),Path(ROOT/'contract_evidence/evidence/model/family_report.py'),
                  Path(ROOT/'contract_evidence/evidence/model/differential_review.py'),
                  Path(ROOT/'scripts/experiments/run_factual_review.py'),Path(ROOT/'scripts/experiments/run_cluster_audit.py')]
    manifest=dict(protocol='verification-of-proposed-families-v1',input_sha256=digest(args.input),
                  proposals_sha256=digest(proposals_file),ledger_sha256=digest(args.ledgers) if args.ledgers else None,
                  records=len(reports),jobs=len(jobs),model=str(model_dir),
                  revision=read(model_dir/'verified-manifest.json')['revision'],settings=engine,max_tokens=args.max_tokens,
                  temperature=0,versions={n:installed_version(n) for n in ('vllm','torch','transformers')},
                  implementation={p.name:digest(p) for p in dependencies})
    directory=args.verify_run or args.output
    if args.verify_run:
        if read(directory/'protocol.json')!=manifest or read(directory/'requests.json')!=request_index:
            raise ValueError('Verification protocol or prompt/schema inventory differs from the archive')
        checks={p.name:digest(p) for p in directory.glob(_PHASE+'-[0-9]*.json')}
        if checks!=read(directory/'receipt-sha256.json'):
            raise ValueError('Raw verification receipts differ from the archived checksums')
        receipts=replay(jobs,tokenizer,directory,_PHASE,context)
    else:
        directory.mkdir(parents=True,exist_ok=False)
        atomic_json(directory/'protocol.json',manifest)
        atomic_json(directory/'requests.json',request_index)
        receipts={}
        if jobs:
            from vllm import LLM
            model=LLM(model=str(model_dir),**engine)
            receipts=generate(jobs,model,tokenizer,context,directory,_PHASE)
        checks={p.name:digest(p) for p in directory.glob(_PHASE+'-[0-9]*.json')}
        atomic_json(directory/'receipt-sha256.json',checks)
    if tasks.keys()!=receipts.keys():
        raise ValueError('Verification receipt inventory mismatch')
    for (cid,family),task in tasks.items():
        receipt=receipts[cid,family]
        error=receipt['error']
        if receipt['called'] and not error:
            try:
                answer=verifier.parse(receipt['raw'],task['material'],family,task['ledger'],task['notes'])
            except ValueError as exc:
                error='invalid_model_record: '+str(exc)
        elif not error:
            error='missing_call'
        if error:
            answer=dict(family=family,status='INSUFFICIENT',origin=None,reason=error,witness=None)
        result=reports[cid]
        result['attestations'][family]=answer
        bucket={'SUPPORTED':'retained','REFUTED':'refuted','INSUFFICIENT':'pending'}[answer['status']]
        result[bucket].append(family)
        if bucket=='retained':
            result['native' if answer['origin']=='native_scope' else 'source'].append(family)
    output=list(reports.values())
    if args.verify_run:
        if read(directory/'reports.json')!=output:
            raise ValueError('Reconstructed verification reports differ')
    else:
        atomic_json(directory/'reports.json',output)
    print(f"{len(reports)} contracts, {len(tasks)} proposed families, {sum(r['called'] for r in receipts.values())} model calls, "
          f"{sum(len(r['retained']) for r in output)} verified positives",flush=True)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('input','proposals','model'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--ledgers',type=Path)
    parser.add_argument('--max-tokens',type=int,default=512)
    out=parser.add_mutually_exclusive_group(required=True)
    out.add_argument('--output',type=Path)
    out.add_argument('--verify-run',type=Path)
    return run(parser.parse_args(argv))


if __name__=='__main__':
    main()
