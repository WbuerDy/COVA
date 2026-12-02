"""Proof of question identity, independent of whether a warning is true.

The small reviewed catalog is deliberately narrower than the category catalog.
Sharing an SWC, a nearby anchor, or prose does not establish equivalence. Unknown
subtypes/constraints remain independent and can still share context downstream.
"""
import re

from contract_evidence.common.schema import digest
from contract_evidence.source.source_index import _mask, _pairs, _range_lines


SCHEMA = 'candidate-hypothesis-v1'
MYTHRIL_UNCHECKED_RETURN = 'Unchecked return value from external call.'
_CALLS = {'call', 'delegatecall', 'staticcall', 'callcode'}
# These are native rule identifiers, not inferred descriptions or capabilities.
_RETURN_RULES = {
    ('slither', 'unchecked-lowlevel'): _CALLS,
    ('slither', 'unchecked-send'): {'send'},
    ('smartcheck', 'SOLIDITY_UNCHECKED_CALL'): _CALLS | {'send'},
    ('mythril', MYTHRIL_UNCHECKED_RETURN): _CALLS | {'send'},
}
_MEMBER = re.compile(r'\.\s*(call|delegatecall|staticcall|callcode|send|transfer)\b')


def _direct_grounding(item, anchor, index):
    """Require report coordinates at the operation, not integration's fallback."""
    lines, quotes = item.get('lines', []), item.get('quotes', [])
    if quotes:
        for quote in quotes:
            spans = [(m.start(), m.end()) for m in re.finditer(re.escape(quote), index['source'])
                     if not lines or set(_range_lines(index['line_starts'], m.start(), m.end())) & set(lines)]
            # A fragment at a check/write is not an operation witness. Multiple
            # possible occurrences are also not proof of a unique report site.
            if len(spans) != 1 or not (spans[0][0] <= anchor['start'] and anchor['end'] <= spans[0][1]):
                return False
            masked = _mask(index['source'])
            prefix = masked[spans[0][0]:anchor['start']]
            suffix = masked[anchor['end']:spans[0][1]]
            if re.search(r'[;{}]', prefix) or re.search(r'[{}]', suffix):
                return False
            if ';' in suffix and suffix.split(';', 1)[1].strip():
                return False
        return True
    if not lines or not set(lines) <= set(anchor['lines']):
        return False
    masked = _mask(index['source'])
    for line in lines:
        start = index['line_starts'][line - 1]
        end = index['line_starts'][line] if line < len(index['line_starts']) else len(masked)
        # A line shared with another statement is not a precise report site,
        # even when there happens to be only one compatible call on that line.
        prefix = masked[start:min(end, anchor['start'])]
        suffix = masked[max(start, anchor['end']):end]
        if (masked[start:end].count(';') > 1 or re.search(r'[;{}]', prefix)
                or re.search(r'[{}]', suffix)):
            return False
    return True


def _direct_report_operations(item, anchors, index):
    """Bind a reported site set; do not broaden single-hypothesis equivalence.

    Disjoint quotes can designate distinct arithmetic sites. Every quote must
    identify exactly one reported anchor and its unique occurrence; a missing
    or ambiguous fragment invalidates the set rather than being discarded.
    """
    quotes = item.get('quotes', [])
    location = item.get('location_range')
    if location is not None:
        if not isinstance(location, dict) or len(quotes) > 1 or index.get('indexing_mode') != 'ast':
            return []
        start, end, quote = (location.get(k) for k in ('start', 'end', 'quote'))
        if (type(start) is not int or type(end) is not int or not 0 <= start < end <= len(index['source'])
                or quote != index['source'][start:end] or quotes and quotes != [quote]):
            return []
        exact = [a['id'] for a in anchors if (a['start'], a['end']) == (start, end)]
        return exact if len(exact) == 1 else []
    if len(quotes) < 2:
        return [anchor['id'] for anchor in anchors if _direct_grounding(item, anchor, index)]
    selected = set()
    for quote in quotes:
        matches = [anchor['id'] for anchor in anchors
                   if _direct_grounding(dict(item, quotes=[quote]), anchor, index)]
        if len(matches) != 1:
            return []
        selected.add(matches[0])
    return [anchor['id'] for anchor in anchors if anchor['id'] in selected]


def _address_receiver(anchor, member, index):
    """Establish address type, never infer it from a method named `call`."""
    masked = _mask(index['source'])
    prefix = masked[anchor['start']:anchor['start'] + member.start()]
    receiver = prefix.strip()
    start = anchor['start'] + len(prefix) - len(prefix.lstrip())
    end = anchor['start'] + len(prefix.rstrip())
    if index['indexing_mode'] == 'ast':
        nodes = [n for n in index['ast_nodes'] if n['start'] == start and n['end'] == end]
        for node in nodes:
            typed = node.get('type')
            spelling = typed.get('typeString') if isinstance(typed, dict) else typed
            if spelling in {'address', 'address payable'}:
                return dict(kind='compiler_ast_receiver_type', start=start, end=end,
                            ast_id=node['id'], type=spelling)
        return None
    # Deliberately narrow lexical fallback: builtins/casts or an unshadowed
    # address parameter. Storage, arrays, inheritance and complex expressions
    # require AST binding instead of a guessed declaration name.
    builtin = re.fullmatch(r'(msg|tx)\s*\.\s*(sender|origin)', receiver)
    if builtin and (builtin.group(1), builtin.group(2)) in {('msg', 'sender'), ('tx', 'origin')}:
        if not re.search(r'\b[A-Za-z_$][\w$]*\s+' + builtin.group(1) + r'\b', masked):
            return dict(kind='language_address_builtin', start=start, end=end)
    cast = re.match(r'address\s*\(', receiver)
    if cast and _pairs(receiver, '(', ')').get(cast.end() - 1) == len(receiver):
        return dict(kind='explicit_address_conversion', start=start, end=end)
    if not re.fullmatch(r'[A-Za-z_$][\w$]*', receiver):
        return None
    declaration = next(d for d in index['declarations'] if d['id'] == anchor['declaration_id'])
    opening = masked.find('(', declaration['start'], declaration['end'])
    closing = _pairs(masked, '(', ')').get(opening)
    if closing is None:
        return None
    parameters = masked[opening + 1:closing - 1].split(',')
    pattern = r'\s*address(?:\s+payable)?\s+' + re.escape(receiver) + r'\s*'
    if sum(bool(re.fullmatch(pattern, p)) for p in parameters) != 1:
        return None
    body = masked[closing:declaration['end']]
    possible_redeclaration = (r'\b[A-Za-z_$][\w$]*(?:\s*\[[^\]]*\])*\s+'
                             r'(?:(?:memory|storage|calldata|payable)\s+)*' + re.escape(receiver) + r'\b')
    if re.search(possible_redeclaration, body):
        return None
    return dict(kind='unshadowed_address_parameter', declaration_id=declaration['id'],
                start=start, end=end)


def identify_hypothesis(item, risk, index):
    """Return {identity, status, reason, basis}; identity is None if unproven.

    For return handling, the relevant state is this call's return status rather
    than an arbitrarily named storage variable. Failure is a semantic condition
    to verify; neither failure reachability nor missing checks is asserted here.
    """
    def independent(reason, basis=None):
        return dict(identity=None, status='independent', reason=reason, basis=basis or {})

    if index is None or risk['location_status'] != 'aligned' or len(risk['anchor_ids']) != 1:
        return independent('location_' + risk['location_status'])
    if item.get('trigger', '').strip() or item.get('state_variables'):
        return independent('unverified_explicit_constraints')
    allowed = _RETURN_RULES.get((item['source'], item.get('detector', '')))
    if item['category'] != 'SWC-104' or allowed is None:
        return independent('rule_semantics_not_proven')
    anchor = next(a for a in index['anchors'] if a['id'] == risk['anchor_ids'][0])
    if not _direct_grounding(item, anchor, index):
        return independent('operation_not_directly_grounded')
    matches = list(_MEMBER.finditer(_mask(index['source'])[anchor['start']:anchor['end']]))
    if anchor['kind'] != 'external_call' or len(matches) != 1 or matches[0].group(1) not in allowed:
        return independent('rule_operation_mismatch')
    receiver_basis = _address_receiver(anchor, matches[0], index)
    if receiver_basis is None:
        return independent('receiver_type_not_proven_address')
    operation = dict(anchor_id=anchor['id'], start=anchor['start'], end=anchor['end'],
                     declaration_id=anchor['declaration_id'], kind=matches[0].group(1))
    return_id = 'return:' + digest([index['snapshot_id'], item['file'], operation])[:24]
    state = dict(kind='operation_return_status', id=return_id,
                 persistent_state='not_required_for_this_property')
    trigger = dict(kind='call_returns_false', state_id=return_id,
                   scope='all_executions_at_this_site', reachability='not_proven')
    identity = dict(schema=SCHEMA, snapshot_id=index['snapshot_id'], file=item['file'],
                    category=item['category'], operation=operation,
                    semantics='unchecked_low_level_return', state=state, trigger=trigger)
    basis = dict(
        snapshot=dict(kind='matched_source_digest', value=index['snapshot_id']),
        file=dict(kind='supplied_source_file', value=item['file']),
        operation=dict(kind='direct_report_coordinates', anchor_id=anchor['id'],
                       start=anchor['start'], end=anchor['end'],
                       indexing_mode=anchor['indexing_mode'], receiver_type=receiver_basis),
        semantics=dict(kind='reviewed_native_rule', catalog=SCHEMA, tool=item['source'],
                       detector=item['detector'], property='unchecked_low_level_return'),
        state=dict(kind='operation_bound_return_status', id=return_id),
        trigger=dict(kind='low_level_call_failure_semantics', operation=matches[0].group(1),
                     reachability='not_proven'))
    return dict(identity=identity, status='proven', reason='same_verification_question', basis=basis)
