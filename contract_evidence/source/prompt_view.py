"""Compact model views of full audit evidence, without shortening Solidity.

This is a projection, not a replacement audit catalogue. Canonical evidence and
code IDs remain unchanged. References inherit their nearest enclosing code_id
and file; code IDs resolve file identity through the retained code catalogue.
File snapshots occur once in source_snapshots. Repeated semantic fields become
explicit collection defaults, with per-kind defaults overriding collection-wide
defaults and row values overriding either. Unrecognized fields are retained.
"""
import copy
from collections import defaultdict

from contract_evidence.common.schema import dumps


_RULES = (
    'Refs inherit code_id/file from their nearest parent; code_id resolves file via code. '
    'Offsets are absolute characters; line_range is inclusive. '
    'Defaults apply by dotted collection path: row > by_kind > all. '
    'State source refs are the union of state/readers/writers and any remaining source_refs.'
)


def _unique(values):
    seen, result = set(), []
    for value in values:
        key = dumps(value)
        if key not in seen:
            seen.add(key)
            result.append(value)
    return result


def _line_range(row):
    lines = row.get('lines')
    if (isinstance(lines, list) and lines and all(type(n) is int for n in lines)
            and lines == list(range(lines[0], lines[-1] + 1))):
        row['line_range'] = [lines[0], lines[-1]]
        row.pop('lines')


class _Projection:
    def __init__(self, value, codes=()):
        self.sources = {}
        self.codes = {}
        if isinstance(value, dict):
            for file, snapshot in value.get('source_snapshots', {}).items():
                self._source(file, snapshot)
        self._gather_sources(value)
        for code in codes:
            identifier = code['id']
            if identifier in self.codes and self.codes[identifier] != code:
                raise ValueError('One code ID cannot identify different source regions')
            self.codes[identifier] = code

    def _source(self, file, snapshot):
        if not isinstance(file, str) or not file or not isinstance(snapshot, str) or not snapshot:
            raise ValueError('Source snapshots require nonempty filenames and hashes')
        if file in self.sources and self.sources[file] != snapshot:
            raise ValueError('Conflicting source snapshots for ' + file)
        self.sources[file] = snapshot

    def _gather_sources(self, value):
        if isinstance(value, dict):
            if 'file' in value and 'snapshot_id' in value:
                self._source(value['file'], value['snapshot_id'])
            for child in value.values():
                self._gather_sources(child)
        elif isinstance(value, list):
            for child in value:
                self._gather_sources(child)

    def _reference(self, raw, parent_code=None, parent_file=None):
        ref = copy.deepcopy(raw)
        code_id = ref.get('code_id', parent_code)
        code = self.codes.get(code_id)
        file = ref.get('file', code['file'] if code else parent_file)
        if code and file != code['file']:
            raise ValueError('Reference file contradicts its code ID')
        if ref.get('snapshot_id') == self.sources.get(file) and file in self.sources:
            ref.pop('snapshot_id', None)
        if code:
            # A retained full declaration establishes its nested references'
            # file and line mapping. Preserve inconsistent/unknown mappings.
            start, end = ref.get('start'), ref.get('end')
            lines = ref.get('lines')
            base_lines = code.get('lines', code.get('line_range'))
            if (type(start) is int and type(end) is int and base_lines
                    and code['start'] <= start <= end <= code['end']):
                first = base_lines[0] + code['text'][:start - code['start']].count('\n')
                last = base_lines[0] + code['text'][:max(start, end - 1) - code['start']].count('\n')
                if lines == list(range(first, last + 1)):
                    ref.pop('lines')
            if ref.get('file') == code['file']:
                ref.pop('file', None)
        elif ref.get('file') == parent_file and parent_file is not None:
            ref.pop('file', None)
        if ref.get('code_id') == parent_code and parent_code is not None:
            ref.pop('code_id', None)
        _line_range(ref)
        return ref

    @staticmethod
    def _state_refs(row):
        """Keep role-specific references; exclude only exact aggregate copies."""
        if row.get('kind') != 'state_dependency' or 'source_refs' not in row:
            return row
        grouped = []
        state = row.get('state', {})
        if isinstance(state, dict) and isinstance(state.get('source_ref'), dict):
            grouped.append(state['source_ref'])
        for role in ('readers', 'writers'):
            for use in row.get(role, []):
                grouped.extend(use.get('source_refs', []))
        identities = {dumps(ref) for ref in grouped}
        remaining = [ref for ref in row['source_refs'] if dumps(ref) not in identities]
        row = dict(row)
        if remaining:
            row['source_refs'] = remaining
        else:
            row.pop('source_refs')
        return row

    def walk(self, value, parent_code=None, parent_file=None):
        if isinstance(value, list):
            return [self.walk(item, parent_code, parent_file) for item in value]
        if not isinstance(value, dict):
            return copy.deepcopy(value)
        value = self._state_refs(value)
        code_id = value.get('code_id', parent_code)
        file = value.get('file', self.codes[code_id]['file'] if code_id in self.codes else parent_file)
        result = {}
        for key, child in value.items():
            if key == 'snapshot_id' and file in self.sources and child == self.sources[file]:
                continue
            if key == 'source_ref' and isinstance(child, dict):
                result[key] = self._reference(child, code_id, file)
            elif key in {'source_refs', 'source_pointers'} and isinstance(child, list):
                result[key] = _unique([self._reference(ref, code_id, file) if isinstance(ref, dict)
                                       else copy.deepcopy(ref) for ref in child])
            else:
                result[key] = self.walk(child, code_id, file)
        scope = result.get('scope')
        if isinstance(scope, dict) and scope.get('code_id') in self.codes:
            scope.pop('declaration_id', None)
            if scope.get('code_id') == code_id:
                scope.pop('code_id')
        if value.get('id') in self.codes:
            result.pop('declaration_id', None)
        _line_range(result)
        return result


def _factor(rows, fields, defaults, collection):
    """Lift only shared semantic values; no rewriting or guessed equivalence."""
    if len(rows) < 2:
        return
    rules = defaults.setdefault(collection, {})

    def shared(group, target):
        if len(group) < 2:
            return
        for field in fields:
            if field not in group[0]:
                continue
            value = group[0][field]
            if not value or any(row.get(field) != value for row in group):
                continue
            # Avoid replacing a tiny value with a larger defaults structure.
            if (len(dumps({field: value})) * (len(group) - 1)) <= len(collection) + 16:
                continue
            target[field] = copy.deepcopy(value)
            for row in group:
                row.pop(field)

    all_defaults = rules.setdefault('all', {})
    shared(rows, all_defaults)
    kinds = defaultdict(list)
    for row in rows:
        if isinstance(row.get('kind'), str):
            kinds[row['kind']].append(row)
    by_kind = rules.setdefault('by_kind', {})
    for kind, group in kinds.items():
        common = {}
        shared(group, common)
        if common:
            by_kind[kind] = common
    if not all_defaults:
        rules.pop('all')
    if not by_kind:
        rules.pop('by_kind')
    if not rules:
        defaults.pop(collection)


def compact_context(context):
    """Return a lossless semantic projection of a selected context catalogue.

    Complete code text, ranges, IDs, bindings, guard ordering and source paths
    remain available. This function has no token limit and never drops evidence
    to make a package fit. The caller must still budget the complete request.
    """
    if not isinstance(context, dict):
        raise ValueError('context must be an object')
    projection = _Projection(context, context.get('code', []))
    result = projection.walk(context)
    result['source_snapshots'] = dict(sorted(projection.sources.items()))
    result['view_rules'] = _RULES
    if 'limitations' in result:
        result['limitations'] = _unique(result['limitations'])
    defaults = result.setdefault('defaults', {})
    guards, summaries = result.get('guards', []), result.get('summaries', [])
    _factor(guards, ('applicability', 'status', 'ordering'), defaults, 'guards')
    _factor([a for g in guards for a in g.get('alternatives', [])],
            ('continuation_status',), defaults, 'guards.alternatives')
    _factor(summaries, ('status', 'unknowns'), defaults, 'summaries')
    _factor([p for s in summaries for p in s.get('preconditions', [])],
            ('status', 'detail'), defaults, 'summaries.preconditions')
    _factor([c for s in summaries for c in s.get('checks', [])],
            ('status',), defaults, 'summaries.checks')
    _factor([e for s in summaries for e in s.get('conditional_effects', [])],
            ('condition',), defaults, 'summaries.conditional_effects')
    _factor(result.get('state_relations', []), ('status', 'unknowns'), defaults, 'state_relations')
    _factor(result.get('missing', []), ('detail',), defaults, 'missing')
    if not defaults:
        result.pop('defaults')
    return result


def compact_risks(risks):
    """Keep each report's claim and exact excerpts; simplify source metadata.

    Package this list with compact_context's source_snapshots (or the equivalent
    aligned file snapshot table). The list does not repeat those hashes. It also
    accepts quote-free report references emitted by workflow._risk_material.
    No safety judgments, claim merging, or text summaries are performed.
    """
    if not isinstance(risks, list) or any(not isinstance(r, dict) for r in risks):
        raise ValueError('risks must be a list of evidence objects')
    return _Projection(risks).walk(risks)
