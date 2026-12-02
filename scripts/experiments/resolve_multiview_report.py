#!/usr/bin/env python3
"""Resolve disagreements using an independently inferred source witness. Never opens labels."""
import argparse
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from contract_evidence.evidence.model import corroborated_report
from contract_evidence.learning.small_model_training import atomic_json
from scripts.experiments.confirm_ranked_candidates import by_id
from scripts.experiments.run_cluster_audit import read,digest


def run(args):
    inputs,opinion,review=[by_id(read(path)) for path in (args.input,args.multiview,args.differential)]
    if inputs.keys()!=opinion.keys() or inputs.keys()!=review.keys():
        raise ValueError('Different contract inventories')
    checked=by_id(read(args.verified)) if args.verified else None
    if checked is not None and checked.keys()!=inputs.keys():
        raise ValueError('Missing contracts in candidate verification')
    reports=[]
    for cid,r in inputs.items():
        m=r['judgment_material']
        snapshots=[u['snapshot'] for u in m['sources']]
        if review[cid]['snapshots']!=snapshots or opinion[cid]['snapshots']!=snapshots:
            raise ValueError('Different source snapshots in prior reviews')
        if checked is not None and checked[cid]['snapshots']!=snapshots:
            raise ValueError('Different candidate verification snapshot')
        result=corroborated_report.resolve_report(m,opinion[cid],review[cid],
                    include_independent=args.include_independent,
                    attestations=checked[cid]['attestations'] if checked is not None else None)
        reports.append(dict(id=cid,snapshots=snapshots,**result))
    manifest=dict(rule='cite agreement; require independent causal witness for a disputed family',
                  input_sha256=digest(args.input),multiview_sha256=digest(args.multiview),
                  differential_sha256=digest(args.differential),projection_sha256=digest(Path(corroborated_report.__file__)),
                  include_independent=args.include_independent,contracts=len(reports),
                  attestation_sha256=digest(args.verified) if args.verified else None,
                  predictions=sum(len(r['retained']) for r in reports))
    directory=args.output or args.verify_run
    if args.verify_run:
        if read(directory/'reports.json')!=reports or read(directory/'protocol.json')!=manifest:
            raise ValueError('Replayed projection differs')
    else:
        directory.mkdir(parents=True,exist_ok=False)
        atomic_json(directory/'protocol.json',manifest)
        atomic_json(directory/'reports.json',reports)
    print(f"{len(reports)} contracts, {manifest['predictions']} sourced findings")


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('input','multiview','differential'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--include-independent',action='store_true',
                   help='Add independent families verified at the same operation by the native cluster audit')
    p.add_argument('--verified',type=Path,help='Require a source-bound causal witness and consider each contrary attestation')
    out=p.add_mutually_exclusive_group(required=True)
    out.add_argument('--output',type=Path)
    out.add_argument('--verify-run',type=Path)
    run(p.parse_args())
