"""Allocate a fixed batch-wide budget to scored, source-bound review families.

Input and output are JSONL with one record per contract. Each input record has id,
snapshot_id and families. Each family has family, priority, protected and sites.
The caller scores evidence and verifies AST membership before allocation. A site
may contain only an ast_id. Supplied source coordinates and identities must agree.
With row.source, snapshot_id is its UTF-8 SHA-256 and spans index characters.
Identical output bytes may be reused. A different existing output raises an error.
"""
import argparse
from bisect import bisect_right
from decimal import Decimal, InvalidOperation
from hashlib import sha256
import json
import math
import os
from pathlib import Path
from tempfile import NamedTemporaryFile


def _agree(fields, key, value):
    if key in fields and fields[key] != value:
        raise ValueError(f'Conflicting {key} on the same source or AST node')
    fields[key] = value


def _name(value, key):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f'{key} must be a nonempty string')
    return value


def _natural(value, key, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError(f'Invalid {key}')
    return value


def _span(value):
    if not isinstance(value, (list, tuple)) or len(value) != 2:
        raise ValueError('Expected a half-open source span')
    start, end = value
    if _natural(start, 'start') >= _natural(end, 'end'):
        raise ValueError('Empty or reversed source span')
    return start, end


def _identities(item, identity):
    for key in ('snapshot_id', 'compilation_id', 'file', 'filename'):
        if key in item:
            _agree(identity, 'file' if key == 'filename' else key, _name(item[key], key))


def _node_fields(site, fields):
    if 'line' in site:
        _agree(fields, 'line', _natural(site['line'], 'line', 1))
    if 'lines' in site:
        lines = site['lines']
        if (not isinstance(lines, list) or not lines or
                any(type(n) is not int or n < 1 for n in lines) or
                any(b != a + 1 for a, b in zip(lines, lines[1:]))):
            raise ValueError('AST lines must form an ordered, contiguous span')
        _agree(fields, 'line', lines[0])
        _agree(fields, 'last_line', lines[-1])
    if 'start' in site or 'end' in site:
        _agree(fields, 'span', _span((site.get('start'), site.get('end'))))
    if 'span' in site:
        _agree(fields, 'span', _span(site['span']))
    if 'quote' in site:
        _agree(fields, 'quote', _name(site['quote'], 'quote'))
    for key in ('owner', 'function_ast_id'):
        if key in site:
            owner = site[key]
            _agree(fields, 'owner', None if owner is None else _natural(owner, key))
    if 'concrete' in site:
        if type(site['concrete']) is not bool:
            raise ValueError('concrete must be a boolean')
        _agree(fields, 'concrete', site['concrete'])


def _check_coordinates(fields, source, starts):
    span, quote = fields.get('span'), fields.get('quote')
    if span is not None:
        start, end = span
        if quote is not None and len(quote) != end - start:
            raise ValueError('Quote length differs from the source span')
        if source is not None:
            if end > len(source) or not source[start:end].strip():
                raise ValueError('AST span is outside code')
            if quote is not None and source[start:end] != quote:
                raise ValueError('Quote differs from the source')
            _agree(fields, 'line', bisect_right(starts, start))
            _agree(fields, 'last_line', bisect_right(starts, end - 1))
    if quote is not None and 'line' in fields:
        _agree(fields, 'last_line', fields['line'] + quote[:-1].count('\n'))
    if source is not None and fields.get('last_line', fields.get('line', 0)) > len(starts):
        raise ValueError('AST line is outside the source')


def _validate_sites(sites, identity, nodes):
    if not isinstance(sites, list) or len(sites) > 3:
        raise ValueError('Each family must have at most three main operations')
    primary_ids = []
    pending = [(site, True) for site in sites]
    while pending:
        site, primary = pending.pop()
        if not isinstance(site, dict):
            raise ValueError('Each operation must be an object')
        ast_id = _natural(site.get('ast_id'), 'ast_id')
        if primary:
            primary_ids.append(ast_id)
        _identities(site, identity)
        _node_fields(site, nodes.setdefault(ast_id, {}))
        if 'role' in site:
            _name(site['role'], 'role')
        for key in ('related', 'related_evidence'):
            if key in site:
                if not isinstance(site[key], list):
                    raise ValueError(f'{key} must be a list')
                pending.extend((child, False) for child in site[key])
    if len(primary_ids) != len(set(primary_ids)):
        raise ValueError('A family cannot repeat a main operation')


def allocate_review(records, *, average=3, max_per_contract=None):
    try:
        limit = Decimal(str(average))
    except (InvalidOperation, ValueError) as exc:
        raise ValueError('Average must be a finite nonnegative number') from exc
    if not limit.is_finite() or limit < 0:
        raise ValueError('Average must be a finite nonnegative number')
    if max_per_contract is not None and (type(max_per_contract) is not int or max_per_contract < 0):
        raise ValueError('Per-contract cap must be a nonnegative integer')
    output = {}
    queue = []
    for row in records:
        if not isinstance(row, dict):
            raise ValueError('Each contract must be an object')
        uid = row.get('id')
        if not isinstance(uid, str) or not uid.strip() or uid in output or 'snapshot_id' not in row:
            raise ValueError('Missing or duplicate contract identity')
        identity, nodes = {}, {}
        _identities(row, identity)
        source = row.get('source')
        starts = None
        if 'source' in row:
            if not isinstance(source, str) or sha256(source.encode('utf-8')).hexdigest() != identity['snapshot_id']:
                raise ValueError('Source does not match the snapshot SHA-256')
            starts = [0] + [i + 1 for i, c in enumerate(source) if c == '\n']
        output[uid] = {**row, 'families': []}
        seen = set()
        if not isinstance(row.get('families'), list):
            raise ValueError('Family offers must be a list')
        for item in row['families']:
            if not isinstance(item, dict):
                raise ValueError('Each family must be an object')
            family, score = item.get('family'), item.get('priority')
            sites = item.get('sites')
            if not isinstance(family, str) or not family or family in seen:
                raise ValueError('Missing or duplicate family within a contract')
            if (type(score) not in (float, int) or type(score) is float and not math.isfinite(score)
                    or type(item.get('protected')) is not bool):
                raise ValueError('Invalid family priority or protection flag')
            _identities(item, identity)
            _validate_sites(sites, identity, nodes)
            seen.add(family)
            queue.append((not item['protected'], -score, uid, family, item))
        for fields in nodes.values():
            _check_coordinates(fields, source, starts)
    remaining = min(len(queue), int(limit * len(output)))
    for _, _, uid, _, item in sorted(queue, key=lambda x: x[:4]):
        if remaining == 0:
            break
        selected = output[uid]['families']
        if max_per_contract is None or len(selected) < max_per_contract:
            selected.append(item)
            remaining -= 1
    return list(output.values())


def _write_sealed(path, chunks):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode='w+b', dir=path.parent) as staged:
        staged.writelines(chunks)
        staged.flush()
        try:
            os.link(staged.name, path)
        except FileExistsError:
            staged.seek(0)
            with path.open('rb') as existing:
                while True:
                    block = staged.read(1 << 20)
                    if block != existing.read(1 << 20):
                        raise FileExistsError(f'Existing artifact has different bytes: {path}') from None
                    if not block:
                        return


def write_sealed_bytes(path, data):
    """Publish complete bytes atomically or verify that an existing artifact is identical."""
    _write_sealed(path, (data,))


def write_rows(path, rows):
    chunks = ((json.dumps(row, ensure_ascii=False, allow_nan=False, separators=(',', ':')) + '\n').encode('utf-8')
              for row in rows)
    _write_sealed(path, chunks)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--offers', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--average', default='3')
    parser.add_argument('--max-per-contract', type=int)
    args = parser.parse_args()
    if args.output.resolve() == args.offers.resolve():
        parser.error('Input and output must be distinct')
    with args.offers.open(encoding='utf-8') as stream:
        selected = allocate_review((json.loads(line) for line in stream if line.strip()), average=args.average,
                                   max_per_contract=args.max_per_contract)
    write_rows(args.output, selected)
    print(json.dumps({'contracts': len(selected), 'families': sum(len(r['families']) for r in selected)}))


if __name__ == '__main__':
    main()
