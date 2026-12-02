#!/usr/bin/env python3
"""Prepare local full datasets without guessing negative or principal labels.

All comments are blanked before analysis, preserving UTF-8 byte offsets and line
breaks. Raw sources are copied separately. Ground truth is positive-only metadata:
native SolidiFI filename categories, explicit DAppSCAN comment annotations, and
exact Solidity token matches to category-organized ZKP sources. No model, analyzer,
network service, or existing experiment is modified by this preparation.
"""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from contract_evidence.common.hashing import bytes_digest as sha


EXPECTED = {'SolidiFI-benchmark': 350, 'DAppSCAN': 59, 'ZKP_contract': 225}
SWC_LABELS = {
    'SWC-100': 'Function default visibility',
    'SWC-101': 'Integer overflow and underflow',
    'SWC-102': 'Outdated compiler version',
    'SWC-103': 'Floating pragma',
    'SWC-104': 'Unchecked call return value',
    'SWC-105': 'Unprotected Ether withdrawal',
    'SWC-107': 'Reentrancy',
    'SWC-108': 'State variable default visibility',
    'SWC-110': 'Assert violation',
    'SWC-111': 'Use of deprecated Solidity functions',
    'SWC-113': 'Denial of service with failed call',
    'SWC-114': 'Transaction order dependence',
    'SWC-115': 'Authorization through tx.origin',
    'SWC-116': 'Block values as a proxy for time',
    'SWC-118': 'Incorrect constructor name',
    'SWC-119': 'Shadowing state variables',
    'SWC-120': 'Weak randomness from chain attributes',
    'SWC-121': 'Missing protection against signature replay attacks',
    'SWC-123': 'Requirement violation',
    'SWC-124': 'Write to arbitrary storage location',
    'SWC-126': 'Insufficient gas griefing',
    'SWC-128': 'Denial of service through block gas limit',
    'SWC-129': 'Typographical error',
    'SWC-135': 'Code with no effects',
}
SOLIDIFI = {
    'Overflow-Underflow': ('solidifi_overflow_underflow', 'Integer overflow and underflow injected category', 'SWC-101'),
    'Re-entrancy': ('solidifi_reentrancy', 'Reentrancy injected category', 'SWC-107'),
    'TOD': ('solidifi_tod', 'Transaction order dependence injected category', 'SWC-114'),
    'Timestamp-Dependency': ('solidifi_timestamp_dependency', 'Timestamp dependency injected category', 'SWC-116'),
    'Unchecked-Send': ('solidifi_unchecked_send', 'Unchecked-Send native injected category: Ether transfer failure and unchecked send behavior; retained as a distinct benchmark category without asserting a one-to-one SWC mapping', None),
    'Unhandled-Exceptions': ('solidifi_unhandled_exceptions', 'Unhandled-Exceptions native injected category: ignored or incorrectly handled external call failures; retained as a distinct benchmark category without asserting a one-to-one SWC mapping', None),
    'tx.origin': ('solidifi_tx_origin', 'Authorization using tx.origin injected category', 'SWC-115'),
}
ZKP = {
    'Integer_Overflow_and_Underflow': 'SWC-101',
    'Unprotected_Ether_Withdrawal': 'SWC-105',
    'Reentrancy': 'SWC-107',
    'Assert_Violation': 'SWC-110',
    'Missing_Protection_Against_Signature_Replay_Attacks': 'SWC-121',
    'Write_to_Arbitrary_Storage_Location': 'SWC-124',
    'DoS_with_Block_Gas_Limit_Gas': 'SWC-128',
}
DAPP_TARGETS = {'SWC-100', 'SWC-101', 'SWC-102', 'SWC-103', 'SWC-104', 'SWC-105',
                'SWC-107', 'SWC-108', 'SWC-111', 'SWC-113', 'SWC-114', 'SWC-116',
                'SWC-118', 'SWC-119', 'SWC-120', 'SWC-123', 'SWC-126', 'SWC-128',
                'SWC-129', 'SWC-135'}
NO_TARGET = 'No target vulnerability found within the analyzed scope; not a safety proof'
LEX = re.compile(rb'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\r\n]*|/\*[\s\S]*?\*/')
TOKENS = re.compile(rb'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[A-Za-z_$][\w$]*|'
                    rb'0[xX][0-9a-fA-F]+|[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|'
                    rb'>>=|<<=|\*\*=|=>|:=|->|\+\+|--|\*\*|&&|\|\||==|!=|<=|>=|<<|>>|'
                    rb'\+=|-=|\*=|/=|%=|&=|\|=|\^=|[^\s]')


def clean_source(raw):
    """Blank comments at byte granularity; never change quoted string literals."""
    return LEX.sub(lambda m: re.sub(rb'[^\r\n]', b' ', m[0])
                   if m[0].startswith(b'/') else m[0], raw).decode('utf-8')


def token_hash(raw):
    tokens = [token.hex() for token in TOKENS.findall(clean_source(raw).encode())]
    return sha(json.dumps(tokens, separators=(',', ':')).encode())


def reference(path):
    data = path.read_bytes()
    return dict(path=str(path), sha256=sha(data), bytes=len(data))


def labels_for(dataset):
    if dataset == 'SolidiFI-benchmark':
        labels = {value[0]: value[1] for value in SOLIDIFI.values()}
    else:
        categories = DAPP_TARGETS if dataset == 'DAppSCAN' else set(ZKP.values())
        labels = {category: SWC_LABELS[category] for category in sorted(categories)}
    return dict(labels, no_target=NO_TARGET)


def _zkp_index(root):
    matches = defaultdict(list)
    for path in sorted(Path(root).rglob('*.sol')):
        category = path.relative_to(root).parts[0]
        if category not in ZKP:
            raise ValueError('Undefined ZKP reference category: ' + category)
        matches[token_hash(path.read_bytes())].append(dict(reference(path), native_category=category,
                                                         mapped_category=ZKP[category]))
    return matches


def _truth(dataset, path, raw, references):
    if dataset == 'DAppSCAN':
        annotations = []
        for comment in LEX.finditer(raw):
            if not comment[0].startswith(b'/'):
                continue
            for match in re.finditer(rb'\bSWC-\d{3}\b', comment[0]):
                category = match[0].decode()
                if category not in DAPP_TARGETS:
                    raise ValueError('Undefined DAppSCAN annotation category: ' + category)
                offset = comment.start() + match.start()
                annotations.append(dict(category=category, line=raw[:offset].count(b'\n') + 1,
                                        byte_offset=offset, comment=comment[0].decode('utf-8')))
        labels = sorted({row['category'] for row in annotations})
        return labels, dict(method='explicit_inline_swc_annotations', source=reference(path),
                            annotations=annotations, native_categories=labels)
    if dataset == 'SolidiFI-benchmark':
        match = re.fullmatch(r'buggy_(\d+)_(.+)\.sol', path.name)
        if not match or match[2] not in SOLIDIFI:
            raise ValueError('Unrecognized SolidiFI filename category: ' + path.name)
        category = match[2]
        value = SOLIDIFI[category]
        return [value[0]], dict(method='explicit_native_filename_category', source=reference(path),
                                native_categories=[category], original_family=match[1],
                                swc_crosswalk=value[2], swc_crosswalk_status=(
                                    'explicit_equivalence' if value[2] else 'not_asserted_ambiguous'))
    fingerprint = token_hash(raw)
    matches = references.get(fingerprint, [])
    return sorted({row['mapped_category'] for row in matches}), dict(
        method='exact_solidity_token_sequence_match', source=reference(path),
        token_sha256=fingerprint, matches=matches,
        native_categories=sorted({row['native_category'] for row in matches}),
        category_unique=len({row['mapped_category'] for row in matches}) == 1)


def prepare_dataset(dataset, source_root, reference_root=None, expected_count=None):
    if dataset not in EXPECTED:
        raise ValueError('Unsupported dataset: ' + dataset)
    source_root = Path(source_root).absolute()
    files = sorted(source_root.rglob('*.sol'))
    if not files or (expected_count is not None and len(files) != expected_count):
        raise ValueError('Unexpected source count for ' + dataset + ': ' + str(len(files)))
    references = _zkp_index(Path(reference_root).absolute()) if dataset == 'ZKP_contract' else {}
    prefix = {'SolidiFI-benchmark': 'sf', 'DAppSCAN': 'da', 'ZKP_contract': 'zk'}[dataset]
    rows, audit = [], []
    for index, path in enumerate(files, 1):
        raw = path.read_bytes()
        source = clean_source(raw)
        if not source.strip():
            raise ValueError('Source is empty after comment blanking: ' + str(path))
        truth_labels, provenance = _truth(dataset, path, raw, references)
        identifier = prefix + str(index).zfill(4)
        row = dict(id=identifier, dataset=dataset, filename='contract.sol', source=source,
                   snapshot_id=sha(source.encode()), raw_source_sha256=sha(raw),
                   raw_source_path=str(path), raw_source_bytes=len(raw),
                   truth=truth_labels[0] if len(truth_labels) == 1 else None,
                   truth_labels=truth_labels,
                   label_status='annotated_positive' if truth_labels else 'unlabeled',
                   label_provenance=provenance, evidence=[], tool_runs=[],
                   upstream_cost=dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)))
        if dataset == 'SolidiFI-benchmark':
            row['origin_family'] = 'SolidiFI:original:' + provenance['original_family']
        rows.append(row)
        audit.append(dict(id=identifier, original=reference(path), snapshot_id=row['snapshot_id'],
                          truth_labels=truth_labels, token_sha256=token_hash(raw)))
    manifest = dict(schema='elsa-full-local-dataset-v1', dataset=dataset, record_count=len(rows),
                    annotated_records=sum(bool(r['truth_labels']) for r in rows),
                    unlabeled_records=sum(not r['truth_labels'] for r in rows),
                    multilabel_records=sum(len(r['truth_labels']) > 1 for r in rows),
                    category_counts=dict(sorted(Counter(c for r in rows for c in r['truth_labels']).items())),
                    native_category_counts=dict(sorted(Counter(c for r in rows for c in
                        r['label_provenance']['native_categories']).items())),
                    source_policy='All comments blanked preserving UTF-8 bytes and CR/LF; quoted strings retained; logical filename contract.sol',
                    label_policy='Positive annotations only; unlisted categories unknown; no negative or safety inference; scalar truth only for one category',
                    reference_policy='ZKP exact Solidity token sequence including strings and compound operators; comments/whitespace ignored; category uniqueness recorded',
                    taxonomy=labels_for(dataset), records=audit,
                    limitations=['Local label provenance is not independent instance-level adjudication.',
                                 'Benchmark injection names in executable identifiers are retained.',
                                 'Token equivalence is lexical, not a claim of original byte identity.'])
    if dataset == 'SolidiFI-benchmark':
        manifest['swc_crosswalk'] = {v[0]: v[2] for v in SOLIDIFI.values()}
        manifest['limitations'].append('Native Unchecked-Send and Unhandled-Exceptions remain distinct; no one-to-one SWC mapping is asserted.')
    return rows, manifest


def _write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + '\n', encoding='utf-8')


def export_dataset(dataset, source_root, output, reference_root=None, expected_count=None):
    output = Path(output)
    if output.exists():
        raise FileExistsError('Refusing existing preparation directory: ' + str(output))
    rows, manifest = prepare_dataset(dataset, source_root, reference_root, expected_count)
    output.mkdir(parents=True)
    (output / 'raw-sources').mkdir()
    for row in rows:
        relative = 'raw-sources/' + row['id'] + '.sol'
        (output / relative).write_bytes(Path(row['raw_source_path']).read_bytes())
        row['raw_source_archive'] = str((output / relative).absolute())
    _write_json(output / 'records.json', rows)
    _write_json(output / 'labels.json', labels_for(dataset))
    manifest['outputs'] = {name: reference(output / (name + '.json')) for name in ('records', 'labels')}
    manifest['importer'] = reference(Path(__file__))
    _write_json(output / 'manifest.json', manifest)
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', required=True, choices=EXPECTED)
    parser.add_argument('--source-root')
    parser.add_argument('--reference-root', default=str(ROOT / 'datasets/ZKP_dataset'))
    parser.add_argument('--output', required=True)
    parser.add_argument('--expected-count', type=int)
    args = parser.parse_args(argv)
    result = export_dataset(args.dataset, args.source_root or ROOT / 'datasets' / args.dataset,
                            args.output, args.reference_root,
                            EXPECTED[args.dataset] if args.expected_count is None else args.expected_count)
    print(json.dumps({key: result[key] for key in ('dataset', 'record_count', 'annotated_records',
                                                 'unlabeled_records', 'multilabel_records', 'category_counts')}))


if __name__ == '__main__':
    main()
