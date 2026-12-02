#!/usr/bin/env python3
"""Audit cached candidate alignment offline; print JSON unless --output is set."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from contract_evidence.evaluations.alignment_validation import validate_alignment_records


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--records', required=True, type=Path)
    parser.add_argument('--raw-manifest', type=Path)
    parser.add_argument('--alignment-k-hop', type=int, default=3)
    parser.add_argument('--max-ambiguity-sinks', type=int, default=3)
    parser.add_argument('--output', type=Path, help='Create a new JSON file; existing paths are refused')
    args = parser.parse_args(argv)
    if args.output is not None and args.output.exists():
        parser.error('--output must name a new file')
    # Policy/registry are fixed before reading even the records JSON. Truth in
    # that file is whitelisted out of generation; raw sidecars are read later.
    from contract_evidence.source.evidence_slices import policy_metadata
    from contract_evidence.evaluations.category_compatibility import registry_metadata
    policy_metadata()
    registry_metadata()
    provenance = {}
    def read_input(key, path):
        data = path.read_bytes()
        provenance[key] = dict(path=str(path.resolve()), sha256=hashlib.sha256(data).hexdigest(), bytes=len(data))
        return json.loads(data)
    records = read_input('records', args.records)
    loader = (lambda: read_input('raw_manifest', args.raw_manifest)) if args.raw_manifest is not None else None
    report = validate_alignment_records(records, raw_manifest_loader=loader,
                                        alignment_k_hop=args.alignment_k_hop, max_ambiguity_sinks=args.max_ambiguity_sinks)
    report['inputs'] = provenance
    text = json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False)+'\n'
    if args.output is None:
        sys.stdout.write(text)
    else:
        with args.output.open('x') as destination:
            destination.write(text)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
