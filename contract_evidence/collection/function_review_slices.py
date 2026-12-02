"""Compiler-bounded function source and operation bindings for second-stage review."""
from collections import defaultdict
from hashlib import sha256
import re

from contract_evidence.common.taxonomy import SMARTBUGS_FAMILIES
from contract_evidence.source.alignment_scopes import verified_ast_context
from contract_evidence.source.source_index import _mask
from .ast_snapper import _Unit, _binding, _name
from .source_first_proposer import masked_source
from .universal_op_index import _OpIndex, _expression, _kind, _type

ORIGIN = 'function_slice_14b'
_WORD = re.compile(r'[A-Za-z_$][A-Za-z0-9_$]*')


def _linked_scopes(ops):
    """Find same-source compiler-resolved methods and attached modifiers."""
    internal = defaultdict(set)
    modifiers = defaultdict(set)
    incomplete = set()
    for aid, node in ops.raw.items():
        owner = ops.owners.get(aid)
        if owner is None:
            continue
        if _kind(node) == 'ModifierInvocation':
            declaration = (node.get('modifierName') or {}).get('referencedDeclaration')
            target = ops.raw.get(declaration, {})
            if _kind(target) != 'ModifierDefinition' or not target.get('body') or declaration not in ops.nodes:
                incomplete.add(owner)
                continue
            modifiers[owner].add(declaration)
            if target.get('virtual'):
                incomplete.add(owner)
        elif _kind(node) == 'FunctionCall' and node.get('kind', 'functionCall') == 'functionCall':
            expression = _expression(node)
            if not _type(expression).startswith('t_function_internal_'):
                continue
            declaration = expression.get('referencedDeclaration')
            target = ops.raw.get(declaration, {})
            if (_kind(target) != 'FunctionDefinition' or not target.get('body') or
                    declaration not in ops.nodes or target.get('virtual')):
                incomplete.add(owner)
                continue
            if declaration != owner:
                internal[owner].add(declaration)
    return internal, modifiers, incomplete


def build_review_slices(index, ctx, path):
    """Return one complete slice per concrete, mutable runtime entry in this file."""
    source = index['source']
    if sha256(source.encode()).hexdigest() != ctx['snapshot_id']:
        raise ValueError('Slice source and compiler snapshot disagree')
    ops = _OpIndex(index, ctx, path)
    ops.prepare()
    nodes, raw = ctx['nodes'], ctx['raw']
    internal, modifiers, incomplete = _linked_scopes(ops)
    masked_coordinates = _mask(source, keep_string_bounds=True)
    _, alias_names = masked_source(source)
    aliases = {name: alias for alias, name in alias_names.items()}

    def mask_names(value):
        return _WORD.sub(lambda match: aliases.get(match[0], match[0]), value)

    def ordered(ids):
        return sorted(ids, key=lambda aid: (nodes[aid]['start'], aid))

    def excerpts(ids):
        text_by_line = defaultdict(list)
        for aid in ordered(ids):
            node = nodes[aid]
            start, end = node['start'], node['end']
            if raw[aid].get('stateVariable') and source[end:end + 1] == ';':
                end += 1
            for line, value in enumerate(masked_coordinates[start:end].split('\n'), node['lines'][0]):
                if value.strip():
                    text_by_line[line].append(mask_names(value.strip()))
        return [dict(line=line, code=' '.join(values)) for line, values in sorted(text_by_line.items())]

    compiler = index['compiler_ast'].get('provenance', {}).get('compiler', {})
    result = []
    for entry in ordered(ops.abi & nodes.keys()):
        declaration = raw[entry]
        if declaration.get('stateMutability') in {'view', 'pure'} or declaration.get('constant'):
            continue
        helpers = internal[entry]
        guards = set().union(*(modifiers[aid] for aid in {entry, *helpers}))
        owners = {entry, *helpers, *guards}
        state = set().union(*(ops.references(raw[aid]) for aid in owners))
        state = {aid for aid in state if aid in nodes and raw[aid].get('stateVariable')}
        pieces = [('storage', state), ('modifier', guards), ('entry', {entry}), ('internal', helpers)]
        sections = [dict(kind=kind, lines=excerpts(ids)) for kind, ids in pieces if ids]
        shown = excerpts(state | owners)
        mutable_lines = excerpts(owners)
        contract = raw.get(declaration.get('scope'), {})
        entry_id = f"{ctx['snapshot_id']}:{ctx['compilation_id']}:{path}:{entry}"
        result.append(dict(
            slice_id=sha256(entry_id.encode()).hexdigest(), file=path, snapshot_id=ctx['snapshot_id'],
            compilation_id=ctx['compilation_id'], compiler_version=compiler.get('version'),
            entry_ast_id=entry, entry=mask_names(_name(declaration)),
            entry_contract=mask_names(contract.get('name', '')), sections=sections, lines=shown,
            allowed_primary_lines=[row['line'] for row in mutable_lines], allowed_owners=ordered(owners),
            incomplete_dispatch=bool(owners & incomplete),
        ))
    return result


class SliceReviewBinder:
    """Restrict existing AST snapping to the verified owners and lines of one slice."""

    def __init__(self, path, file, *, graph=None):
        self.unit = _Unit(path, file, 0, None, graph or {})
        slices = build_review_slices(file['index'], self.unit.ctx, path)
        self.slices = {row['slice_id']: row for row in slices}

    def bind(self, row, receipt, family):
        if any(receipt.get(key) != row.get(key) for key in ('snapshot_id', 'compilation_id', 'slice_id')):
            return None, 'receipt_snapshot_mismatch'
        expected = self.slices.get(row['slice_id'])
        if expected is None or any(row.get(key) != value for key, value in expected.items()):
            return None, 'slice_snapshot_mismatch'
        if family not in SMARTBUGS_FAMILIES:
            raise ValueError('Unknown review family')
        if receipt.get('decision') != 'yes':
            return None, 'not_affirmative'
        line = receipt.get('primary_line')
        shown = {item['line'] for item in row['lines']}
        requested = receipt.get('linked_lines')
        if (type(line) is not int or line not in row['allowed_primary_lines'] or not isinstance(requested, list)
                or len(requested) > 2 or any(type(link) is not int or link not in shown for link in requested)):
            return None, 'line_not_shown'
        reason = receipt.get('reason')
        confidence, severity = receipt.get('confidence'), receipt.get('severity')
        if (not isinstance(reason, str) or not reason.strip() or len(reason) > 400
                or any(type(score) is not int or not 1 <= score <= 5 for score in (confidence, severity))):
            return None, 'malformed_review'
        scopes = set(row['allowed_owners'])
        entry = row['entry_ast_id']
        name = _name(self.unit.owners[entry])
        anchor, level, origin = self.unit.primary(line, name, scopes=scopes)
        if anchor is None:
            return None, 'no_operation_in_resolved_scope'
        primary = _binding(self.unit, anchor['ast_id'])
        if primary['line'] not in shown:
            return None, 'operation_not_shown'
        links = self.unit.links(anchor, origin, dict.fromkeys(n for n in requested if n != line), name,
                               scopes=scopes, entry=entry)
        related = [link for link in links if link['line'] in shown and link['function_ast_id'] in scopes]
        signal = sha256(f"{row['slice_id']}:{anchor['ast_id']}".encode()).hexdigest()
        return dict(primary, category=family, rule=ORIGIN, stage_source=ORIGIN, signal_id=signal,
                    evidence_role='review_hypothesis', rationale=reason, static_vote=False,
                    op_kind=anchor['op_kind'], snap_level=level, related_evidence=related,
                    slice_id=row['slice_id'], entry_ast_id=entry, confidence=confidence, severity=severity,
                    requested_global_line=line), None


def rank_review_sites(sites):
    """Return at most three distinct primary operations in fixed confidence order."""
    ranked = sorted(sites, key=lambda site: (-site['confidence'], -site['severity'], site['snap_level'],
                                             site['start'], site['entry_ast_id'], site['ast_id']))
    unique = {}
    for site in ranked:
        unique.setdefault((site['file'], site['ast_id']), site)
    return list(unique.values())[:3]
