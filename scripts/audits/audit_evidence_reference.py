#!/usr/bin/env python3
"""Audit frozen reference integrity, optionally compare two target prediction lists.

Never infer, train, relabel, overwrite results, or certify semantic correctness.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from contract_evidence.evaluations.evidence_reference import audit_reference
from contract_evidence.evaluations.evidence_reference_metrics import compare_references
from contract_evidence.common.schema import strict_json


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT, help='Root containing authorized relative source/artifact paths')
    parser.add_argument('--reference', type=Path, required=True)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--current', type=Path)
    parser.add_argument('--output', type=Path, required=True, help='Fresh output file')
    args = parser.parse_args()
    try:
        if args.output.exists() or args.output.is_symlink():
            raise ValueError('Output must be fresh')
        if bool(args.baseline) != bool(args.current):
            raise ValueError('Both baseline and current predictions are required for comparison')
        hashes = {}

        def read(path, role):
            raw = path.read_bytes()
            hashes[role] = dict(path=str(path), sha256=hashlib.sha256(raw).hexdigest())
            return strict_json(raw.decode('utf-8'))

        audit = audit_reference(read(args.reference, 'reference'), args.root)
        result = dict(reference_audit=audit, input_files=hashes, model_calls=0,
                      eligible_for_full_run=False, semantic_truth_verified=False)
        if args.baseline is not None:
            result['comparison'] = compare_references(audit, read(args.baseline, 'baseline'), read(args.current, 'current'))
        content = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + '\n'
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('x', encoding='utf-8') as stream:
            stream.write(content)
    except (OSError, ValueError, TypeError) as exc:
        parser.exit(2, 'Reference audit failed: ' + str(exc) + '\n')
    print(json.dumps(dict(output=str(args.output), cases=audit['counts']['cases'],
                          unreviewed=audit['counts']['unreviewed'], eligible_for_full_run=False)))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
