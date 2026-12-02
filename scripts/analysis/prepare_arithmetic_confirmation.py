#!/usr/bin/env python3
"""Prepare one local arithmetic artifact; no model requests or source upload."""
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from contract_evidence.confirmations.arithmetic_confirmation import analyze_source


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input',type=Path)
    parser.add_argument('output',type=Path)
    parser.add_argument('--solc',required=True,type=Path)
    parser.add_argument('--python',type=Path,default=ROOT/'.venv-elsa/bin/python')
    parser.add_argument('--timeout',type=float,default=30)
    parser.add_argument('--max-steps',type=int,default=256)
    parser.add_argument('--solver-timeout-ms',type=int,default=100)
    args=parser.parse_args()
    if args.output.exists():parser.error('Output already exists; use a new path to retain provenance')
    record=json.loads(args.input.read_text())
    if not isinstance(record,dict) or not isinstance(record.get('source'),str):
        parser.error('Expected one JSON evidence record with a source string')
    artifact=analyze_source(record['source'],python=args.python,solc=args.solc,timeout=args.timeout,
                            max_steps=args.max_steps,solver_timeout_ms=args.solver_timeout_ms)
    record['arithmetic_confirmation']=artifact
    with args.output.open('x') as handle:
        json.dump(record,handle,ensure_ascii=False,indent=2);handle.write('\n')
    counts={status:sum(row['status']==status for row in artifact['findings'])
            for status in ('all_values_in_range','not_proven','unknown')}
    print(json.dumps(dict(status=artifact['status'],findings=len(artifact['findings']),checks=counts,model_calls=0)))
    return 0 if artifact['status']=='ok' else 2


if __name__=='__main__':raise SystemExit(main())
