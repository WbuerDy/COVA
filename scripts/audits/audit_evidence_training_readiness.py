#!/usr/bin/env python3
"""Write a fresh readiness diagnosis; never train or generate supervision."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from contract_evidence.evaluations.evidence_training_readiness import audit_corpus


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data', type=Path, required=True, help='Frozen candidate corpus directory')
    parser.add_argument('--output', type=Path, required=True, help='Fresh JSON report path; never overwritten')
    args = parser.parse_args()
    try:
        if args.output.exists() or args.output.is_symlink():
            raise ValueError('output path must be fresh')
        report = audit_corpus(args.data)
        content = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + '\n'
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('x', encoding='utf-8') as stream:
            stream.write(content)
    except (OSError, ValueError, TypeError) as exc:
        parser.exit(2, f'audit failed: {exc}\n')
    print(json.dumps(dict(output=str(args.output), training_ready=report['training_ready'],
                          training_rows=report['splits']['train']['rows'],
                          deficits=len(report['deficits']), assessment_kind=report['assessment_kind'])))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
