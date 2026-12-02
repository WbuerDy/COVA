"""Lossless, opt-in sharing of repeated JSON evidence structures.

Aliases only change the representation. They confer neither evidence identity nor
citation permission, and expanding an envelope recovers its original JSON value.
"""

from __future__ import annotations

from collections import Counter
import json
import math
import re


POLICY = 'shared_structures_v1'
_MIN_INPUT_BYTES = 65536
_MIN_STRUCTURE_BYTES = 64
_MAX_EXPANDED_BYTES = 64 * 1024 * 1024
_RESERVED = frozenset(('$ref', 'shared_structures', 'shared_layouts', 'structure_encoding'))
_ID = re.compile(r's[1-9][0-9]*\Z')
_LAYOUT_ID = re.compile(r'l[1-9][0-9]*\Z')
_ROW_HEADER = re.compile(r'@l[1-9][0-9]*\Z')
_INTERPRETATION = (
    'Lossless shared JSON structures: replace each exact {"$ref":"s<number>"} '
    'object with the corresponding shared_structures value, recursively. '
    'Each array ["@l<number>",value1,...] is an exact object: its ordered keys '
    'are shared_layouts["l<number>"], paired positionally with the values after '
    'the header. Recursively restore rows and references in all values. '
    'Read that expanded value in its original position before applying all '
    'evidence and reasoning instructions. Arrays retain their order; scalar '
    'values and types are unchanged. Lowercase s/l aliases are representation '
    'references, not evidence IDs, facts, or citation permissions. Original '
    'uppercase F/G/O/S/etc. evidence IDs '
    'and all candidate-specific citation permissions remain authoritative. '
    'The shared_structures, shared_layouts and structure_encoding fields are '
    'encoding metadata only; never cite their aliases as evidence.'
)


def _metadata() -> dict:
    return {'version': 1, 'policy': POLICY, 'interpretation': _INTERPRETATION}


def _json(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False,
                      separators=(',', ':'), sort_keys=True).encode('utf-8')


def _bounded(size: int) -> int:
    if size > _MAX_EXPANDED_BYTES:
        raise ValueError('shared structure expanded-output limit exceeded')
    return size


def _row_id(value) -> str | None:
    if (type(value) is list and value and type(value[0]) is str
            and _ROW_HEADER.fullmatch(value[0])):
        return value[0][1:]
    return None


def _copy_json(value, active: set[int], *, reserved: bool):
    """Validate real JSON types and copy without retaining mutable aliases."""
    if type(value) in (dict, list):
        identity = id(value)
        if identity in active:
            raise ValueError('cycle in JSON input')
        active.add(identity)
        try:
            if type(value) is list:
                if reserved and _row_id(value) is not None:
                    raise ValueError('reserved shared-layout row header collision')
                return [_copy_json(item, active, reserved=reserved) for item in value]
            if any(type(key) is not str for key in value):
                raise ValueError('JSON object keys must be strings')
            if reserved and _RESERVED.intersection(value):
                raise ValueError('reserved shared-structure key collision')
            return {key: _copy_json(item, active, reserved=reserved)
                    for key, item in value.items()}
        finally:
            active.remove(identity)
    if value is None or type(value) in (str, bool, int):
        return value
    if type(value) is float and math.isfinite(value):
        return value
    raise ValueError('input contains a non-JSON value')


def _envelope(data: dict) -> None:
    if type(data) is not dict:
        raise ValueError('shared encoding requires a JSON object envelope')
    if '$ref' in data:
        raise ValueError('reserved reference key cannot replace the envelope')


def _encoded(data: dict) -> bool:
    return any(key in data for key in ('structure_encoding', 'shared_structures', 'shared_layouts'))


def _expand(data: dict) -> dict:
    """Validate the graph and its expanded size before allocating expansion."""
    copied = _copy_json(data, set(), reserved=False)
    metadata = copied.get('structure_encoding')
    if (type(metadata) is not dict or type(metadata.get('version')) is not int
            or metadata != _metadata()):
        raise ValueError('invalid shared structure encoding metadata')
    table = copied.get('shared_structures')
    layouts = copied.get('shared_layouts', {})
    if type(table) is not dict or type(layouts) is not dict or not (table or layouts):
        raise ValueError('invalid or empty shared encoding tables')
    if any(not _ID.fullmatch(key) for key in table):
        raise ValueError('invalid shared structure ID')
    if any(type(value) not in (dict, list) for value in table.values()):
        raise ValueError('shared structure definitions must be objects or arrays')
    layout_overhead: dict[str, int] = {}
    for key, fields in layouts.items():
        if (not _LAYOUT_ID.fullmatch(key) or type(fields) is not list or len(fields) < 2
                or any(type(field) is not str for field in fields)
                or fields != sorted(set(fields)) or _RESERVED.intersection(fields)):
            raise ValueError('invalid shared layout definition')
        layout_overhead[key] = _bounded(2 + len(fields) - 1 + sum(len(_json(field)) + 1 for field in fields))
    payload = {key: value for key, value in copied.items()
               if key not in ('shared_structures', 'shared_layouts', 'structure_encoding')}
    sizes: dict[str, int] = {}
    visiting: set[str] = set()
    reached: set[str] = set()
    reached_layouts: set[str] = set()
    dependencies: dict[str, set[str]] = {key: set() for key in table}

    def definition_size(key: str) -> int:
        if key not in table:
            raise ValueError(f'unknown shared structure reference: {key}')
        reached.add(key)
        if key in visiting:
            raise ValueError('shared structure reference cycle')
        if key not in sizes:
            visiting.add(key)
            sizes[key] = value_size(table[key], key)
            visiting.remove(key)
        return sizes[key]

    def value_size(value, owner: str | None = None) -> int:
        if type(value) is dict:
            if '$ref' in value:
                ref = value['$ref']
                if set(value) != {'$ref'} or type(ref) is not str or not _ID.fullmatch(ref):
                    raise ValueError('malformed shared structure reference')
                if owner is not None:
                    dependencies[owner].add(ref)
                return definition_size(ref)
            if _RESERVED.intersection(value):
                raise ValueError('reserved shared-structure key collision')
            size = 2
            for index, (key, item) in enumerate(value.items()):
                size = _bounded(size + bool(index) + len(_json(key)) + 1 + value_size(item, owner))
            return size
        if type(value) is list:
            layout = _row_id(value)
            if layout is not None:
                if layout not in layouts:
                    raise ValueError(f'unknown shared layout reference: {layout}')
                if len(value) != len(layouts[layout]) + 1:
                    raise ValueError('shared layout row arity does not match its fields')
                reached_layouts.add(layout)
                size = layout_overhead[layout]
                for item in value[1:]:
                    size = _bounded(size + value_size(item, owner))
                return size
            size = 2
            for index, item in enumerate(value):
                size = _bounded(size + bool(index) + value_size(item, owner))
            return size
        return _bounded(len(_json(value)))

    value_size(payload)
    if reached != set(table):
        raise ValueError('unused shared structure definitions')
    if reached_layouts != set(layouts):
        raise ValueError('unused shared layout definitions')
    # Check graph cycles before checking order, so cycle diagnostics are stable.
    earlier: set[str] = set()
    for key in sorted(table, key=lambda item: int(item[1:])):
        if not dependencies[key] <= earlier:
            raise ValueError('shared structure definitions must reference earlier IDs')
        earlier.add(key)

    def materialize(value):
        if type(value) is dict:
            if '$ref' in value:
                return materialize(table[value['$ref']])
            return {key: materialize(item) for key, item in value.items()}
        if type(value) is list:
            layout = _row_id(value)
            if layout is not None:
                return {key: materialize(item) for key, item in zip(layouts[layout], value[1:])}
            return [materialize(item) for item in value]
        return value

    return materialize(payload)


def _share_layouts(payload: dict, table: dict) -> tuple[dict, dict, dict]:
    """Replace profitable repeated object shapes with positional rows."""
    counts: Counter[tuple[str, ...]] = Counter()

    def count(value, *, root: bool = False):
        if type(value) is dict:
            if not root and len(value) >= 2:
                counts[tuple(sorted(value))] += 1
            for item in value.values():
                count(item)
        elif type(value) is list:
            for item in value:
                count(item)

    count(payload, root=True)
    for definition in table.values():
        count(definition)
    selected: dict[tuple[str, ...], str] = {}
    layouts: dict[str, list[str]] = {}
    for fields, occurrences in sorted(counts.items()):
        if occurrences < 3:
            continue
        layout = f'l{len(layouts) + 1}'
        # Values cancel exactly. Replacing each object saves its field names
        # and colons, minus the row header and the extra array comma.
        per_row = sum(len(_json(field)) + 1 for field in fields) - 1 - len(_json('@' + layout))
        table_cost = len(_json(layout)) + 1 + len(_json(list(fields))) + bool(layouts)
        if occurrences * per_row > table_cost:
            selected[fields] = layout
            layouts[layout] = list(fields)

    def rewrite(value, *, root: bool = False):
        if type(value) is dict:
            fields = tuple(sorted(value))
            if not root and fields in selected:
                return ['@' + selected[fields]] + [rewrite(value[key]) for key in fields]
            return {key: rewrite(item) for key, item in value.items()}
        if type(value) is list:
            return [rewrite(item) for item in value]
        return value

    return (rewrite(payload, root=True),
            {key: rewrite(value) for key, value in table.items()}, layouts)


def expand_shared(data: dict) -> dict:
    """Return an independent ordinary envelope, rejecting malformed encodings.

    The maximum expanded canonical UTF-8 JSON size is 64 MiB. Definition
    sizes are memoized before any alias is expanded, including for hostile
    graphs with exponential reference amplification.
    """
    try:
        _envelope(data)
        if _encoded(data):
            return _expand(data)
        copied = _copy_json(data, set(), reserved=True)
        _bounded(len(_json(copied)))
        return copied
    except RecursionError as exc:
        raise ValueError('JSON structure nesting exceeds supported depth') from exc


def encode_shared(data: dict) -> dict:
    """Share repeated object/array values only when the full wire is smaller.

    Object keys are visited in sorted order; arrays retain their order. IDs
    follow deterministic child-before-parent traversal. Existing valid
    representations are preserved, including newly added protocol feedback.
    """
    try:
        _envelope(data)
        if _encoded(data):
            _expand(data)
            return _copy_json(data, set(), reserved=False)
        original = _copy_json(data, set(), reserved=True)
        original_size = _bounded(len(_json(original)))
        if original_size < _MIN_INPUT_BYTES:
            return original
        counts: Counter[bytes] = Counter()
        structures: dict[bytes, object] = {}

        def collect(value):
            if type(value) is dict:
                for key in sorted(value):
                    collect(value[key])
            elif type(value) is list:
                for item in value:
                    collect(item)
            else:
                return
            canonical = _json(value)
            if len(canonical) >= _MIN_STRUCTURE_BYTES:
                counts[canonical] += 1
                structures.setdefault(canonical, value)

        collect(original)
        aliases = {canonical: f's{index}' for index, canonical in enumerate(
            (canonical for canonical in structures if counts[canonical] >= 2), 1)}

        def rewrite(value, *, root: bool = False):
            if type(value) not in (dict, list):
                return value
            ref = None if root else aliases.get(_json(value))
            if ref is not None:
                return {'$ref': ref}
            if type(value) is dict:
                return {key: rewrite(value[key]) for key in sorted(value)}
            return [rewrite(item) for item in value]

        payload = rewrite(original, root=True)
        table = {ref: rewrite(structures[canonical], root=True)
                 for canonical, ref in aliases.items()}

        def count_references(value, uses):
            if type(value) is dict:
                if '$ref' in value:
                    uses[value['$ref']] += 1
                else:
                    for item in value.values():
                        count_references(item, uses)
            elif type(value) is list:
                for item in value:
                    count_references(item, uses)

        # A repeated parent often makes a previously repeated child single-use.
        # Inline those definitions, then repeat because removing unused parents
        # can expose additional unused or single-use children.
        while table:
            uses: Counter[str] = Counter()
            count_references(payload, uses)
            for definition in table.values():
                count_references(definition, uses)
            remove = {ref for ref in table if uses[ref] < 2}
            if not remove:
                break

            def inline(value):
                if type(value) is dict:
                    if '$ref' in value and value['$ref'] in remove:
                        return inline(table[value['$ref']])
                    return {key: inline(item) for key, item in value.items()}
                if type(value) is list:
                    return [inline(item) for item in value]
                return value

            payload = inline(payload)
            table = {ref: inline(definition) for ref, definition in table.items() if ref not in remove}

        # Re-number after pruning so surviving IDs are compact and deterministic.
        renames = {ref: f's{index}' for index, ref in enumerate(table, 1)}

        def rename(value):
            if type(value) is dict:
                if '$ref' in value:
                    return {'$ref': renames[value['$ref']]}
                return {key: rename(item) for key, item in value.items()}
            if type(value) is list:
                return [rename(item) for item in value]
            return value

        result = rename(payload)
        table = {renames[ref]: rename(value) for ref, value in table.items()}
        result, table, layouts = _share_layouts(result, table)
        if not table and not layouts:
            return original
        result['shared_structures'] = table
        result['shared_layouts'] = layouts
        result['structure_encoding'] = _metadata()
        return result if len(_json(result)) < original_size else original
    except RecursionError as exc:
        raise ValueError('JSON structure nesting exceeds supported depth') from exc
