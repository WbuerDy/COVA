#!/usr/bin/env python3
"""Inventory existing local Solidity exposure and deduplicate pinned source records."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from contract_evidence.data.public_corpus import ExclusionIndex, build_exclusion_index, deduplicate_records


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path('.'))
    parser.add_argument('--index', type=Path, required=True)
    parser.add_argument('--exclude-root', type=Path, action='append', default=[])
    parser.add_argument('--include-root', type=Path, action='append', help='Explicitly selected prior dataset/input root eligible for exclusion; repeat as needed')
    parser.add_argument('--reference-inventory', action='store_true', help='Read-only all-local inventory; cannot be used to admit/reject new sources')
    parser.add_argument('--manifest', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--inventory-only', action='store_true')
    args = parser.parse_args()
    if not args.inventory_only and (not args.manifest or not args.output):
        parser.error('--manifest and --output are required unless --inventory-only')
    if args.reference_inventory and (not args.inventory_only or args.include_root):
        parser.error('--reference-inventory requires --inventory-only and no --include-root')
    if not args.reference_inventory and not args.include_root:
        parser.error('Select explicit --include-root values, or use --reference-inventory --inventory-only')
    progress = lambda event: print(json.dumps(event, sort_keys=True), flush=True)
    if args.index.exists():
        index = ExclusionIndex(args.index)
        if Path(index.summary()['root']).resolve() != args.root.resolve():
            raise ValueError('Exclusion index root differs from requested workspace')
        expected = None if args.reference_inventory else sorted(str(p.resolve()) for p in args.include_root)
        actual = index.summary().get('included_roots')
        if expected != (None if actual is None else sorted(actual)):
            raise ValueError('Existing index has different selected roots')
    else:
        index = build_exclusion_index(args.root, args.index, args.exclude_root, progress, args.include_root)
    summary_path = args.index.with_suffix('.json')
    write_json(summary_path, index.summary())
    if not args.inventory_only:
        # Dedup is an exposure check, not a scholarly/licensing/training eligibility gate.
        records = [json.loads(line) for line in args.manifest.read_text().splitlines() if line.strip()]
        admitted, rejected, summary = deduplicate_records(records, args.root, index, progress)
        args.output.mkdir(parents=True, exist_ok=True)
        for filename, rows in [('dedup-admitted.jsonl', admitted), ('dedup-rejected.jsonl', rejected)]:
            path = args.output / filename
            if path.exists():
                raise ValueError('Refusing to overwrite dedup output: ' + str(path))
            path.write_text(''.join(json.dumps(row, sort_keys=True) + '\n' for row in rows))
        summary.update(input_manifest=str(args.manifest), input_manifest_sha256=hashlib.sha256(args.manifest.read_bytes()).hexdigest(),
                       exclusion_index=str(args.index), exclusion_summary=str(summary_path),
                       training_eligibility='Not asserted: scholarly publication, license, and independent label evidence require separate gates.')
        write_json(args.output / 'dedup-summary.json', summary)
        progress(summary)
    else:
        progress({'stage': 'inventory_complete', **{key: index.summary()[key] for key in ('source_occurrences', 'unique_sources', 'errors')}})
    index.close()


if __name__ == '__main__':
    main()
