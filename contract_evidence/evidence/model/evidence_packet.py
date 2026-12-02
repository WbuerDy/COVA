"""A strict typed boundary between local Solidity analysis and model evidence.

Source, names, detector prose, AST metadata and original provenance stay in the
audit object.  The packet is built field by field from controlled vocabulary;
it is not a serialized source catalogue with a blacklist applied afterwards.
"""
from __future__ import annotations

import copy
import json
import re
from collections import defaultdict
from fractions import Fraction

from contract_evidence.collection.candidates import _observation, align_candidates
from contract_evidence.source.context import build_shared_context, select_context
from contract_evidence.compiler.compiler_builtins import hash_builtin_role
from contract_evidence.common.schema import digest
from contract_evidence.source.source_index import _ast_walk, _attrs, _mask, _node_kind, _pairs


_CATEGORY = re.compile(
    r'(?:SWC-\d{3}|benchmark_other|short_address|solidifi_overflow_underflow|solidifi_reentrancy|'
    r'solidifi_tod|solidifi_timestamp_dependency|solidifi_unchecked_send|'
    r'solidifi_unhandled_exceptions|solidifi_tx_origin)\Z')
_SOLIDIFI_CATEGORIES = {
    'SWC-101': ('solidifi_overflow_underflow',),
    'SWC-107': ('solidifi_reentrancy',),
    'SWC-114': ('solidifi_tod',),
    'SWC-116': ('solidifi_timestamp_dependency',),
    'SWC-115': ('solidifi_tx_origin',),
    # SWC-104 alone cannot distinguish these native benchmark hypotheses.
    'SWC-104': ('solidifi_unchecked_send', 'solidifi_unhandled_exceptions'),
}
_ID = re.compile(r'[CROGDFSMTVPBX]\d+\Z')
_OPERATORS = {'+', '-', '*', '/', '%', '**', '++', '--', '==', '!=', '<', '>',
              '<=', '>=', '&&', '||', '!', '~', '&', '|', '^', '<<', '>>', '=',
              '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>=', 'delete'}
_OPERATION_KINDS = {'arithmetic', 'write', 'state_write', 'external_call', 'call',
                    'environment', 'destruction'}
_GUARD_KINDS = {'require', 'assert', 'if', 'while', 'for', 'revert', 'modifier_application'}
_RESOLUTIONS = {'resolved', 'unknown', 'ambiguous', 'unresolved', 'lexical_candidate',
                'dynamic', 'external_boundary', 'conservative_lexical'}
_GAPS = {'unresolved_anchor', 'unlocated_candidate', 'unresolved_source_file',
         'unverified_source_pointer', 'ambiguous_state', 'unresolved_state',
         'library_implementation', 'ambiguous_import', 'unresolved_import',
         'lexical_declaration_ambiguity', 'inheritance_cycle', 'ambiguous_inheritance',
         'unresolved_inheritance', 'ambiguous_modifier', 'unresolved_modifier',
         'modifier_without_placeholder', 'dynamic_dispatch', 'ambiguous_call',
         'unresolved_call', 'state_shadowing', 'expression_structure_unknown',
         'other_analysis_gap', 'unresolved_control_flow', 'untranslated_precondition'}
_BUILTIN_ROLES = {
    'this': 'current_contract',
    'msg.sender': 'message_sender', 'msg.value': 'message_value',
    'msg.data': 'message_data', 'msg.sig': 'message_selector',
    'tx.origin': 'transaction_origin', 'tx.gasprice': 'transaction_gas_price',
    'block.timestamp': 'block_timestamp', 'block.number': 'block_number',
    'block.difficulty': 'block_difficulty', 'block.prevrandao': 'block_randomness',
    'block.coinbase': 'block_producer', 'block.gaslimit': 'block_gas_limit',
    'block.chainid': 'chain_id', 'block.basefee': 'block_base_fee',
}
_BUILTIN_CALLS = {'require', 'assert', 'revert', 'keccak256', 'sha256', 'ripemd160',
                  'ecrecover', 'blockhash', 'addmod', 'mulmod', 'gasleft',
                  'selfdestruct', 'suicide', 'abi_encode', 'abi_decode'}
_UNITS = {'wei': 1, 'gwei': 10 ** 9, 'szabo': 10 ** 12, 'finney': 10 ** 15, 'ether': 10 ** 18,
          'seconds': 1, 'minutes': 60, 'hours': 3600, 'days': 86400, 'weeks': 604800, 'years': 31536000}
_SEMANTICS = [
    'reports_are_hypotheses_not_verdicts',
    'unknown_capability_or_tool_silence_is_not_negative_evidence',
    'syntactic_order_is_not_execution_or_dominance_proof',
    'guards_apply_only_within_their_recorded_scope',
    'library_checks_do_not_protect_unrelated_operations',
    'conditional_library_effects_require_reachable_execution',
    'lexical_bindings_and_dynamic_dispatch_remain_unverified',
    'omitted_and_unmapped_evidence_cannot_establish_safety',
    'no_source_or_unrestricted_text_is_available_in_this_packet',
    'symbol_types_apply_to_matching_symbol_ids_absent_types_are_unknown',
]

# Every string and key admitted at the public boundary has a fixed vocabulary,
# except category codes and opaque IDs.  No arbitrary text field exists.
_KEYS = set('''schema_version source_policy candidates evidence tool_runs coverage semantics
id category alignment evidence_ids deferred_evidence_ids tool_observations run_id status support scope observation capabilities
polarity report_ids kind function_id file_id function_kind visibility indexing_mode body_shape modifier_count branch_count
operation order block_ids expression operator operands operand arguments callee base index
member_id role literal_kind value type_family bits symbol_ids operators roles structure
guard_kind condition condition_dependency_ids applicability operation_relations operation_id source_order scope_relation
control_ids application_order resolution alternatives target_function_id placeholder_count
segments phase start_order end_order continuation_guard_id continuation_function_id
target_function_ids external_boundary failure_reporting execution_context outcome receiver_basis
state_id readers writers orders operation_ids return_ids summary_id precondition_kinds check_ids
conditional_effects effect condition_status missing_kind candidate_ids related_ids
tool supports target_report_count unmapped_report_count target_candidate_count target_report_count
excluded_unmapped_reports selected_function_count total_function_count unreported_categories
scope_kind parent_report_ids provenance_status expression_basis target_categories
omitted_context_function_count omitted_context_operation_count
unassessed_opaque_region_count unresolved_gap_count
operation_inventory indexed_operation_count
result_binding options postfix
compiler version
symbol_types types type_basis slots symbol_id
control_path guard_id branch
argument_bindings argument parameter binding_status binding_basis placeholders
result_symbol_ids intervening_write_ids value_relation
preconditions
accesses access_basis
failure_check backend direct_operation_ids predicate_values condition_values rollback_check
arithmetic_check solver_version reentry_check protection_kind reentry_scope_hint
state_lifecycle declaration_id contract_id initialization writes unknown_effects value_status
current_call_value_shape
local_reference data_location declared_location declaration_initializer_status
reference_binding_body
array_length_policy
failure_path helper_shape result_symbol_id return_id helper_guard_id event_operation_ids
helper_operation_ids caller_reference_count callers call_relation_id caller_shape success_effect_ids
modifiers modifier_shape event_binding
entry_reference_scope
failure_context context_shape scope_functions precondition_ids prefix_effect_ids argument_operation_ids applied_function_id
target_symbol_id parameter_symbol_ids helper_symbol_id native_call_relation_id
predicate_completions entry_function_id query_operation_id helper_function_id predicate_guard_id predicate_operation_id
helper_return_ids entry_operation_ids entry_shape query_shape
'''.split())
_STRINGS = (_OPERATORS | _OPERATION_KINDS | _GUARD_KINDS | _RESOLUTIONS | _GAPS |
            set(_BUILTIN_ROLES.values()) | _BUILTIN_CALLS | set(_SEMANTICS) | set('''
strict_no_source report function operation guard call_relation state_relation library_summary missing_fact
aligned ambiguous rejected unlocated support refute neutral mixed ok failed timeout unsupported unknown
supported covered outside reported unavailable silent slither mythril smartcheck source_patterns other
constructor fallback receive modifier public external internal private ast lexical_fallback
single_expression two_expressions expression_then_placeholder if_chain other_body acyclic_body arithmetic_postcondition_body result_guard_body
compiler_builtin compiler_local_boolean_revert
compiler_storage_path
before after overlaps different_declaration encloses_risk_syntax different_branch_or_scope same_function
requires_call_or_modifier_path not_proven before_placeholder between_placeholders after_placeholder
body_without_placeholder conditional_not_verified documented_assumption unspecified_caller_assumptions
reachable_execution_required revert_on_failure success_flag caller_context static_context callee_context
builtin_address explicit_address_cast address_declaration address_state_declaration
candidate_evidence_available insufficient_target_evidence target_candidate_context
binary unary assignment index member symbol builtin literal conditional tuple type_conversion
lexical_features unknown_expression unverified boolean integer number string_literal address_literal
state parameter local referenced_symbol unknown_symbol unsigned_integer signed_integer address bytes
mapping array string contract function_type call_value call_gas call send transfer delegatecall staticcall
callcode length balance return verified_parent_refs partial_parent_refs no_parent_refs source_ast lexical_features
call_options assigned discarded used_in_expression known compiler_ast lexical_declaration omitted
true_branch false_branch loop_body do_body
bound_syntax
symbol_identity_only
control_transfer function_return loop_break loop_continue transaction_revert
assumption_not_verified
direct_syntax array_mutator storage_argument possible_dependency
array_push array_pop
all_failure_paths_revert local_failure_continuation
slither_z3 all_values_in_range entry_arithmetic_range
protected ether_repeat_withdrawal mutex prepaid_balance
unspecified unmodeled_claim
declaration_default explicit_initializer construction runtime single_contract declaring_contract
invariant inheritance opaque_call storage_alias inline_assembly unsupported_construction
unsupported_write incomplete_ast inventory_limit
single_entry_exact_forward
struct storage memory calldata default absent present
straight_line_reference_assignments
native_append_only
private_return_failure assigned_bool_events_terminal_return pure_checks_final_if
pure_checks_single_placeholder compiler_event
no_local_references
terminal_failure_context single_base_terminal_callers completed_entry_predicate
flat_nonrepeating_body direct_predicate_only_return pure_scalar_return
'''.split()))


def invariant_state_value(lifecycle, state_id, metadata):
    """A scalar constant after successful simple construction, never a SAT witness."""
    if (lifecycle.get('binding_basis')!='compiler_ast' or lifecycle.get('scope_kind')!='single_contract'
            or lifecycle.get('unknown_effects') or metadata.get('type_basis')!='compiler_ast'):
        return None
    def literal(expr):
        value=expr.get('value')
        if expr.get('kind')!='literal':return None
        if metadata.get('type_family')=='boolean':return value if type(value) is bool else None
        bits=metadata.get('bits')
        if (metadata.get('type_family')!='unsigned_integer' or type(bits) is not int
                or bits not in range(8,257,8) or type(value) is not int or not 0<=value<2**bits):return None
        return value
    value=literal(lifecycle.get('initialization',{}).get('expression',{}))
    if value is None:return None
    for write in lifecycle.get('writes',[]):
        expr=write.get('expression',{});operands=expr.get('operands',[])
        if (write.get('phase')!='construction' or expr.get('kind')!='assignment' or expr.get('operator')!='='
                or len(operands)!=2 or operands[0].get('kind')!='symbol'
                or operands[0].get('id')!=state_id):return None
        value=literal(operands[1])
        if value is None:return None
    return value


def extend_operation_inventory(candidate, *source_packets):
    """Append source counts for newly granted function citation permissions.

    Counts are immutable per function, while supplement dependency closure can
    add functions to a candidate. Never infer total syntax from visible facts.
    Historical candidates without provenance keep their conservative behavior.
    """
    if 'operation_inventory' not in candidate:
        return
    known = {row['function_id']: row for row in candidate['operation_inventory']}
    sources = dict(known)
    for packet in source_packets:
        for owner in packet['candidates']:
            for row in owner.get('operation_inventory', []):
                function = row['function_id']
                if function in sources and sources[function] != row:
                    raise ValueError('Changed source operation inventory')
                sources[function] = row
    permissions = set(candidate['evidence_ids']) | set(candidate.get('deferred_evidence_ids', []))
    added = {key for key in permissions if key.startswith('F')} - set(known)
    if added - set(sources):
        raise ValueError('Missing source operation inventory for supplement')
    candidate['operation_inventory'].extend(copy.deepcopy(sources[key]) for key in sorted(added))


def validate_packet(packet):
    """Reject unrestricted fields/strings and broken candidate fact references."""
    if isinstance(packet, dict) and ('evidence_sets' in packet or any(c.get('evidence_set_ids') for c in packet.get('candidates', []))):
        from contract_evidence.evidence.model.evidence_groups import expand_packet
        return validate_packet(expand_packet(packet))
    def visit(value):
        if isinstance(value, dict):
            if set(value) - _KEYS:
                raise ValueError('Unapproved evidence-packet field')
            if 'rollback_check' in value and (value.get('kind')!='guard'
                    or value.get('guard_kind') not in ('require','assert')
                    or value['rollback_check'] not in ('compiler_builtin','compiler_local_boolean_revert')):
                raise ValueError('Invalid compiler rollback origin')
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)
        elif isinstance(value, str):
            if value not in _STRINGS and not _ID.fullmatch(value) and not _CATEGORY.fullmatch(value):
                raise ValueError('Unrestricted text is forbidden in evidence packets')
        elif value is not None and type(value) not in {bool, int}:
            raise ValueError('Evidence values must be typed JSON primitives')
    if not isinstance(packet, dict) or packet.get('source_policy') != 'strict_no_source':
        raise ValueError('A strict evidence packet is required')
    from .semantic_alignment_projection import validate as validate_alignment
    validate_alignment(packet, _CATEGORY)
    ordinary = dict(packet)
    ordinary.pop('semantic_alignment', None)
    ordinary['candidates'] = [{k: v for k, v in c.items() if k != 'alignment_metadata'} for c in packet.get('candidates', [])]
    visit(ordinary)
    for symbol in packet.get('symbol_types', []):
        if 'local_reference' not in symbol:
            continue
        reference = symbol['local_reference']
        if (symbol.get('type_basis') != 'compiler_ast'
                or symbol.get('type_family') not in ('struct', 'array', 'mapping', 'bytes', 'string')
                or not isinstance(reference, dict)
                or set(reference) != {'binding_basis', 'data_location', 'declared_location',
                                       'declaration_initializer_status'}
                or reference['binding_basis'] != 'compiler_ast'
                or reference['data_location'] not in ('storage', 'memory', 'calldata')
                or reference['declared_location'] not in ('default', reference['data_location'])
                or reference['declaration_initializer_status'] not in ('absent', 'present', 'unknown')):
            raise ValueError('Invalid compiler local reference metadata')
    facts = packet.get('evidence', [])
    for fact in facts:
        if 'entry_reference_scope' in fact and (fact.get('kind') != 'function'
                or fact.get('function_kind') != 'function' or fact.get('visibility') not in ('public', 'external')
                or fact['entry_reference_scope'] != 'no_local_references'):
            raise ValueError('Invalid compiler entry reference scope')
        if 'reference_binding_body' in fact and (fact.get('kind') != 'function'
                or fact.get('function_kind') != 'function'
                or fact['reference_binding_body'] != 'straight_line_reference_assignments'):
            raise ValueError('Invalid compiler reference-binding body')
        if 'current_call_value_shape' in fact and (fact.get('kind') != 'function'
                or fact.get('function_kind') != 'function' or fact.get('visibility') not in ('public', 'external')
                or fact['current_call_value_shape'] != 'single_entry_exact_forward'):
            raise ValueError('Invalid whole-contract current-call value shape')
        if 'branch_count' in fact and (fact.get('kind')!='function'
                or type(fact['branch_count']) is not int or fact['branch_count']<0):
            raise ValueError('Invalid compiler branch inventory')
        if 'reentry_scope_hint' in fact and (fact.get('kind')!='report' or fact.get('category')!='SWC-107'
                or fact['reentry_scope_hint'] not in ('unspecified','unmodeled_claim')):
            raise ValueError('Invalid reentry report scope hint')
        if 'reentry_check' in fact:
            check=fact['reentry_check']
            if (fact.get('kind')!='operation' or fact.get('operation')!='external_call'
                    or not isinstance(check,dict) or set(check)!={'backend','version','solver_version','status','scope','protection_kind'}
                    or check.get('backend')!='slither_z3' or check.get('version')!=[0,11,5]
                    or check.get('solver_version')!=[4,15,4] or check.get('status')!='protected'
                    or any(type(n) is not int for n in check['version']+check['solver_version'])
                    or check.get('scope')!='ether_repeat_withdrawal'
                    or check.get('protection_kind') not in ('mutex','prepaid_balance')):
                raise ValueError('Invalid native reentry confirmation')
        if 'arithmetic_check' in fact:
            check=fact['arithmetic_check']
            if (fact.get('kind')!='operation' or fact.get('operation') not in ('arithmetic','call')
                    or not isinstance(check,dict) or set(check)!={'backend','version','solver_version','status','scope'}
                    or check.get('backend')!='slither_z3' or check.get('version')!=[0,11,5]
                    or check.get('solver_version')!=[4,15,4] or check.get('status')!='all_values_in_range'
                    or any(type(n) is not int for n in check['version']+check['solver_version'])
                    or check.get('scope')!='entry_arithmetic_range'):
                raise ValueError('Invalid native arithmetic confirmation')
        if 'direct_operation_ids' in fact:
            direct = fact['direct_operation_ids']
            if (fact.get('kind') != 'report' or not isinstance(direct, list)
                    or any(not isinstance(k, str) or k not in fact.get('operation_ids', []) for k in direct)
                    or len(direct) != len(set(direct))):
                raise ValueError('Invalid direct report operation binding')
        if 'failure_check' not in fact: continue
        check = fact['failure_check']
        if (fact.get('kind') != 'operation' or fact.get('operation') != 'external_call'
                or not isinstance(check, dict) or set(check) - {'backend', 'version', 'status', 'scope', 'predicate_values'}
                or check.get('backend') != 'slither' or check.get('scope') != 'local_failure_continuation'
                or check.get('status') not in {'all_failure_paths_revert', 'not_proven', 'unknown'}
                or not isinstance(check.get('version'), list) or len(check['version']) != 3
                or any(type(n) is not int or n < 0 for n in check['version'])):
            raise ValueError('Invalid native failure confirmation')
        predicates=check.get('predicate_values',[])
        guard_ids={f['id'] for f in facts if f.get('kind')=='guard' and f.get('guard_kind') in ('require','assert')}
        seen=set()
        if not isinstance(predicates,list):raise ValueError('Invalid native predicate observations')
        for row in predicates:
            if (not isinstance(row,dict) or set(row)!={'guard_id','condition_values'}
                    or not isinstance(row['guard_id'],str) or row['guard_id'] not in guard_ids
                    or row['guard_id'] in seen or not isinstance(row['condition_values'],list)
                    or not row['condition_values'] or len(row['condition_values'])>3
                    or any(v is not None and type(v) is not bool for v in row['condition_values'])
                    or len(set(row['condition_values']))!=len(row['condition_values'])):
                raise ValueError('Invalid native predicate observations')
            seen.add(row['guard_id'])
    ids = [fact.get('id') for fact in facts]
    if len(ids) != len(set(ids)) or any(not isinstance(key, str) or not _ID.fullmatch(key) for key in ids):
        raise ValueError('Evidence IDs must be unique opaque IDs')
    candidates = packet.get('candidates', [])
    candidate_ids = [candidate.get('id') for candidate in candidates]
    if len(candidate_ids) != len(set(candidate_ids)):
        raise ValueError('Candidate IDs must be unique')
    for candidate in candidates:
        if not re.fullmatch(r'C\d+', candidate.get('id', '')):
            raise ValueError('Candidate IDs must be opaque')
        if not _CATEGORY.fullmatch(candidate.get('category', '')):
            raise ValueError('Candidate categories must be original target labels')
        if set(candidate.get('evidence_ids', [])) - set(ids):
            raise ValueError('Candidate refers to absent evidence')
        if 'deferred_evidence_ids' in candidate:
            deferred = candidate['deferred_evidence_ids']
            if (not isinstance(deferred, list)
                    or any(not isinstance(k, str) or not re.fullmatch(r'[FDGOMRS]\d+', k) for k in deferred)
                    or len(deferred) != len(set(deferred))
                    or set(deferred) & set(candidate.get('evidence_ids', []))):
                raise ValueError('Invalid deferred evidence permissions')
    by_id = {f['id']: f for f in facts}
    from contract_evidence.verification.execution.evidence_failure_paths import validate_trace
    from contract_evidence.verification.execution.evidence_failure_context import validate_context
    from contract_evidence.verification.execution.evidence_predicate_completion import validate_completions
    for fact in facts:
        if 'failure_path' in fact:
            validate_trace(fact, by_id)
        if 'failure_context' in fact:
            validate_context(fact, by_id)
        if 'predicate_completions' in fact:
            validate_completions(fact, by_id)
        if 'event_binding' in fact and (fact.get('kind') != 'operation'
                or fact.get('operation') != 'call' or fact.get('indexing_mode') != 'ast'
                or fact['event_binding'] != 'compiler_event'):
            raise ValueError('Invalid compiler event identity')
    for candidate in candidates:
        if 'operation_inventory' not in candidate:
            continue  # Historical packets have no local omission provenance.
        inventory = candidate['operation_inventory']
        permissions = set(candidate.get('evidence_ids', [])) | set(candidate.get('deferred_evidence_ids', []))
        functions = {key for key in permissions if key.startswith('F')}
        counts = {}
        if not isinstance(inventory, list):
            raise ValueError('Invalid local operation inventory')
        for row in inventory:
            if (not isinstance(row, dict) or set(row) != {'function_id', 'indexed_operation_count'}
                    or not isinstance(row.get('function_id'), str)
                    or row['function_id'] not in functions or row['function_id'] in counts
                    or type(row.get('indexed_operation_count')) is not int or row['indexed_operation_count'] < 0):
                raise ValueError('Invalid local operation inventory')
            counts[row['function_id']] = row['indexed_operation_count']
        if set(counts) != functions:
            raise ValueError('Incomplete local operation inventory')
        for function, count in counts.items():
            retained = sum(f.get('kind') == 'operation' and f.get('function_id') == function
                           and f['id'] in permissions for f in facts)
            if retained > count:
                raise ValueError('Local operation inventory contradicts retained facts')

    def check_control_path(path, function):
        if not isinstance(path, list):
            raise ValueError('Control path must be a list')
        for frame in path:
            if not isinstance(frame, dict) or set(frame) != {'guard_id', 'branch'}:
                raise ValueError('Invalid control frame')
            guard = by_id.get(frame['guard_id'], {})
            kinds = {'true_branch': {'if'}, 'false_branch': {'if'},
                     'loop_body': {'for', 'while'}, 'do_body': {'while'}}.get(frame['branch'], set())
            if (guard.get('kind') != 'guard' or guard.get('guard_kind') not in kinds
                    or guard.get('function_id') != function):
                raise ValueError('Control path must reference its local condition guard')
    for fact in facts:
        check_control_path(fact.get('control_path', []), fact.get('function_id'))
        if 'condition_dependency_ids' in fact:
            dependencies=fact['condition_dependency_ids']
            if (fact.get('kind')!='guard' or 'condition' not in fact or not isinstance(dependencies,list)
                    or any(not isinstance(key,str) for key in dependencies)
                    or len(dependencies)!=len(set(dependencies))
                    or any(by_id.get(key,{}).get('kind')!='call_relation'
                           or by_id[key].get('function_id')!=fact.get('function_id') for key in dependencies)):
                raise ValueError('Condition dependencies must reference unique local calls')
        for relation in fact.get('operation_relations', []):
            if fact.get('kind') == 'operation':
                operation = by_id.get(relation.get('operation_id'), {})
                if (fact.get('operation') != 'state_write' or operation.get('kind') != 'operation'
                        or operation.get('function_id') != fact.get('function_id')
                        or relation.get('scope_relation') != 'same_function'
                        or type(operation.get('order')) is not int or type(fact.get('order')) is not int
                        or relation.get('source_order') != ('before' if fact['order'] < operation['order'] else
                            'after' if fact['order'] > operation['order'] else 'overlaps')):
                    raise ValueError('State write order must agree with its local operation anchor')
            if 'result_symbol_ids' not in relation:
                continue
            operation = by_id.get(relation.get('operation_id'), {})
            symbols = set(relation['result_symbol_ids'])
            if (operation.get('kind') != 'operation' or operation.get('operation') != 'external_call'
                    or not symbols or relation.get('value_relation') != 'symbol_identity_only'
                    or not symbols <= set(operation.get('result_binding', {}).get('symbol_ids', []))
                    or not symbols <= _Projection.expression_symbols(fact.get('condition'))):
                raise ValueError('Return-symbol relation must reference the actual call binding and condition')
            for key in relation.get('intervening_write_ids', []):
                write = by_id.get(key, {})
                if (write.get('kind') != 'operation' or write.get('operation') not in {'write', 'state_write'}
                        or write.get('function_id') != operation.get('function_id')
                        or write.get('function_id') != fact.get('function_id')
                        or not operation['order'] < write.get('order', -1) < fact['order']
                        or not symbols & _Projection.written_symbols(write.get('expression'))):
                    raise ValueError('Intervening write must reference a matching local write in source order')
        for alternative in fact.get('alternatives', []):
            target = alternative.get('target_function_id')
            if 'return_ids' in alternative:
                ids = alternative['return_ids']
                if (fact.get('kind') != 'call_relation' or not isinstance(ids, list)
                        or any(not isinstance(key, str) for key in ids) or len(ids) != len(set(ids))
                        or any(by_id.get(key, {}).get('effect') != 'function_return'
                               or by_id[key].get('function_id') != target for key in ids)):
                    raise ValueError('Call return links must reference unique returns of its target')
            for segment in alternative.get('segments', []):
                if 'operation_ids' not in segment: continue
                ids = segment['operation_ids']
                if (fact.get('guard_kind') != 'modifier_application' or not isinstance(ids, list)
                        or any(not isinstance(key, str) for key in ids) or len(ids) != len(set(ids))
                        or any(by_id.get(key, {}).get('kind') != 'operation'
                               or by_id[key].get('function_id') != target
                               or not segment['start_order'] <= by_id[key]['order'] < segment['end_order']
                               for key in ids)):
                    raise ValueError('Modifier segment operations must belong to its function and source range')
            for placeholder in alternative.get('placeholders', []):
                check_control_path(placeholder.get('control_path', []), alternative.get('target_function_id'))
        for effect in fact.get('conditional_effects', []):
            check_control_path(effect.get('control_path', []), fact.get('function_id'))
        if fact['kind'] == 'library_summary':
            for key in fact.get('check_ids', []):
                guard = by_id.get(key, {})
                is_check=(guard.get('kind')=='guard' or guard.get('kind')=='control_transfer'
                          and guard.get('effect')=='transaction_revert')
                if not is_check or guard.get('function_id') != fact.get('function_id'):
                    raise ValueError('Library check must belong to the summarized function')
        if fact['kind'] == 'call_relation':
            targets = fact.get('target_function_ids', [])
            if any(by_id.get(key, {}).get('kind') != 'function' for key in targets):
                raise ValueError('Call targets must resolve to functions')
            for alternative in fact.get('alternatives', []):
                if alternative.get('target_function_id') not in targets:
                    raise ValueError('Call argument binding must name a declared target')
                if 'summary_id' in alternative:
                    summary = by_id.get(alternative['summary_id'], {})
                    if summary.get('kind') != 'library_summary' or summary.get('function_id') != alternative['target_function_id']:
                        raise ValueError('Call summary must belong to its target')
        if fact['kind'] == 'state_relation':
            if ('array_length_policy' in fact and (fact['array_length_policy'] != 'native_append_only'
                    or fact.get('state_lifecycle', {}).get('binding_basis') != 'compiler_ast')):
                raise ValueError('Invalid array length policy')
            life=fact.get('state_lifecycle')
            if life is not None:
                fields={'binding_basis','declaration_id','contract_id','initialization','writes',
                        'unknown_effects','scope_kind','value_status','value'}
                if (not isinstance(life,dict) or set(life)!=fields
                        or life['binding_basis']!='compiler_ast'
                        or any(not isinstance(life[k],str) or not re.fullmatch(r'X[1-9][0-9]*',life[k])
                               for k in ('declaration_id','contract_id'))
                        or life['scope_kind'] not in ('single_contract','declaring_contract')
                        or life['value_status'] not in ('invariant','unknown')
                        or not isinstance(life['writes'],list) or len(life['writes'])>64
                        or not isinstance(life['unknown_effects'],list)
                        or any(x not in ('inheritance','opaque_call','storage_alias','inline_assembly',
                            'unsupported_construction','unsupported_write','incomplete_ast','inventory_limit')
                               for x in life['unknown_effects'])):
                    raise ValueError('Invalid state lifecycle')
                init=life['initialization']
                if (not isinstance(init,dict) or set(init)!={'kind','expression'}
                        or init['kind'] not in ('declaration_default','explicit_initializer')
                        or not isinstance(init['expression'],dict)):
                    raise ValueError('Invalid state initialization')
                for write in life['writes']:
                    if (not isinstance(write,dict) or set(write)!={'phase','declaration_id','order','expression'}
                            or write['phase'] not in ('construction','runtime')
                            or type(write['order']) is not int or write['order']<0
                            or not isinstance(write['expression'],dict)
                            or not isinstance(write['declaration_id'],str)
                            or not re.fullmatch(r'X[1-9][0-9]*',write['declaration_id'])):
                        raise ValueError('Invalid lifecycle write')
                types={s['id']:s for s in packet.get('symbol_types',[])}
                value=invariant_state_value(life,fact['state_id'],types.get(fact['state_id'],{}))
                expected='invariant' if value is not None else 'unknown'
                if (life['value_status']!=expected or life['value']!=value or type(life['value']) is not type(value)):
                    raise ValueError('Inconsistent invariant state value')
            for use in fact.get('readers', []) + fact.get('writers', []):
                if by_id.get(use.get('function_id'), {}).get('kind') != 'function':
                    raise ValueError('State use must resolve to a function')
                for access in use.get('accesses', []):
                    check_control_path(access.get('control_path', []), use['function_id'])
    return packet


def _function_structure(node):
    """Whole compiler body, before any candidate-local operation selection.

    A fixed structural vocabulary certifies statement completeness without
    exporting code, identifiers, or ASTs. Missing/unsupported bodies stay unknown.
    """
    if _node_kind(node) not in ('FunctionDefinition', 'ModifierDefinition'):
        return {}
    if 'nodeType' in node:
        body = node.get('body')
        modifiers = node.get('modifiers', [])
    else:
        children = node.get('children', [])
        blocks = [n for n in children if _node_kind(n) == 'Block']
        body = blocks[0] if len(blocks) == 1 else None
        modifiers = [n for n in children if _node_kind(n) == 'ModifierInvocation']
    shape = 'unknown'
    if isinstance(body, dict) and _node_kind(body) == 'Block':
        statements = body.get('statements') if 'nodeType' in body else body.get('children')
        if isinstance(statements, list):
            kinds = tuple(_node_kind(n) for n in statements)
            shape = {('ExpressionStatement',): 'single_expression',
                     ('ExpressionStatement', 'ExpressionStatement'): 'two_expressions',
                     ('ExpressionStatement', 'PlaceholderStatement'): 'expression_then_placeholder'
                     }.get(kinds, 'other_body')
            # A complete chain, never a selected subset of a larger body. Else,
            # declarations, returns, loops and assembly are deliberately excluded.
            leaves=statements;saw_if=False
            while len(leaves)==1 and _node_kind(leaves[0])=='IfStatement':
                branch=leaves[0];children=branch.get('children',[])
                yes=branch.get('trueBody') if 'nodeType' in branch else children[1] if len(children)>=2 else None
                no=branch.get('falseBody') if 'nodeType' in branch else children[2] if len(children)>2 else None
                if no is not None or not isinstance(yes,dict):break
                saw_if=True
                leaves=(yes.get('statements',[]) if 'nodeType' in yes else yes.get('children',[])) if _node_kind(yes)=='Block' else [yes]
            if saw_if and leaves and all(_node_kind(n)=='ExpressionStatement' for n in leaves):shape='if_chain'
    def branches(statement,result_bindings=False):
        if not isinstance(statement, dict):return None
        kind=_node_kind(statement)
        children=statement.get('children', [])
        if kind=='ExpressionStatement':return 0
        if result_bindings and kind=='VariableDeclarationStatement':
            declarations=statement.get('declarations',[n for n in children if _node_kind(n)=='VariableDeclaration'])
            if (len(declarations)!=1 or not isinstance(declarations[0],dict)
                    or _node_kind(declarations[0])!='VariableDeclaration'
                    or _type_fields(_attrs(declarations[0])).get('type_family')!='boolean'
                    or _attrs(declarations[0]).get('storageLocation')=='storage'
                    or _attrs(declarations[0]).get('stateVariable') is True):return None
            return 0
        if kind=='Block':
            items=statement.get('statements') if 'nodeType' in statement else children
        elif kind=='IfStatement':
            items=([statement.get('trueBody'),statement.get('falseBody')]
                   if 'nodeType' in statement else children[1:])
            items=[x for x in items if x is not None]
            if not items:return None
        else:return None
        if not isinstance(items,list):return None
        counts=[branches(x,result_bindings) for x in items]
        return None if any(x is None for x in counts) else sum(counts)+(kind=='IfStatement')
    count=branches(body)
    result_body=False
    if count is None:
        count=branches(body,True)
        result_body=count is not None
    # A separate shape admits scalar bindings and a terminal value return for
    # arithmetic postconditions. Existing expression-only certificates keep
    # their narrower meaning; declarations never widen those proof rules.
    flat=False
    if isinstance(body,dict) and _node_kind(body)=='Block':
        items=body.get('statements') if 'nodeType' in body else body.get('children')
        if (isinstance(items,list) and items and _node_kind(items[-1])=='Return'
                and all(_node_kind(n) in ('ExpressionStatement','VariableDeclarationStatement') for n in items[:-1])):
            flat=True
            for statement in items[:-1]:
                if _node_kind(statement)!='VariableDeclarationStatement':continue
                children=statement.get('children',[])
                declarations=statement.get('declarations',[n for n in children if _node_kind(n)=='VariableDeclaration'])
                initial=statement.get('initialValue',children[-1] if children and _node_kind(children[-1])!='VariableDeclaration' else None)
                if (len(declarations)!=1 or not isinstance(declarations[0],dict)
                        or _node_kind(declarations[0])!='VariableDeclaration' or not isinstance(initial,dict)
                        or _attrs(declarations[0]).get('storageLocation')=='storage'):
                    flat=False;break
            returned=items[-1].get('expression',(items[-1].get('children') or [None])[0])
            if not isinstance(returned,dict):flat=False
            if flat:count=0
    # Statement paths omit expression-level branching and tuple evaluation
    # order. Never promote a require hidden there to a mandatory predecessor.
    for expression,_ in _ast_walk(body):
        kind=_node_kind(expression)
        if kind=='Conditional':count=None;flat=False;result_body=False;break
        if kind=='TupleExpression' and len(expression.get('components',expression.get('children',[])))!=1:
            count=None;flat=False;result_body=False;break
        if (flat or result_body) and kind in ('InlineAssembly','NewExpression','FunctionCallOptions'):
            count=None;flat=False;result_body=False;break
        if kind=='BinaryOperation' and _attrs(expression).get('operator') in ('&&','||'):
            unsafe=False
            for nested,_ in _ast_walk(expression):
                nested_kind=_node_kind(nested);attrs=_attrs(nested)
                if (nested_kind in ('Assignment','NewExpression')
                        or nested_kind=='UnaryOperation' and attrs.get('operator') in ('++','--','delete')
                        or nested_kind=='FunctionCall' and not (attrs.get('type_conversion') or attrs.get('kind')=='typeConversion')):
                    unsafe=True;break
            if unsafe:count=None;flat=False;result_body=False;break
    if flat:shape='arithmetic_postcondition_body'
    elif result_body:shape='result_guard_body'
    result=dict(body_shape=shape,modifier_count=len(modifiers))
    if count is not None:
        result['branch_count']=count
        if shape=='other_body':result['body_shape']='acyclic_body'
    return result


def _choice(value, allowed, fallback='unknown'):
    return value if isinstance(value, str) and value in allowed else fallback


def _compiler_rollback_builtin(callee, target=None):
    """Require compiler builtin identity, never just an absent declaration.

    Modern solc uses a distinctive builtin function type even when its builtin
    declaration reference is positive. Legacy exports without that type need
    a negative compiler reference and the exact one-Boolean signature.
    """
    if target or _node_kind(callee)!='Identifier':return False
    attrs=_attrs(callee);name=attrs.get('name',attrs.get('value'))
    if name not in ('assert','require'):return False
    description=attrs.get('typeDescriptions',{})
    identifier=description.get('typeIdentifier')
    if isinstance(identifier,str) and identifier.startswith('t_function_'+name+'_'):return True
    reference=attrs.get('referencedDeclaration')
    signature=attrs.get('type',description.get('typeString'))
    return (not identifier and type(reference) is int and reference<0
            and signature in ('function (bool)','function (bool) pure'))


def _explicit_execution_relations(packet):
    """Index existing syntax relations; do not assert path execution or safety."""
    facts = packet['evidence']; by_id = {f['id']: f for f in facts}
    # The callback suspension point is an interaction. Pairing every state
    # write with every arithmetic/write report creates a quadratic index of
    # redundant start ordinals and can exceed the model's context window.
    reported = {oid for f in facts if f['kind'] == 'report' for oid in f['operation_ids']
                if by_id[oid].get('operation') == 'external_call'}
    for fact in facts:
        if fact.get('operation') == 'state_write':
            permitted = {oid for c in packet['candidates'] if fact['id'] in c['evidence_ids']
                         for oid in c['evidence_ids']} & reported
            fact['operation_relations'] = [dict(operation_id=oid,
                source_order='before' if fact['order'] < by_id[oid]['order'] else
                             'after' if fact['order'] > by_id[oid]['order'] else 'overlaps',
                scope_relation='same_function') for oid in sorted(permitted)
                if by_id[oid]['function_id'] == fact['function_id']]
        for alternative in fact.get('alternatives', []):
            target = alternative['target_function_id']
            # A summary's body may be appended later. Do not mutate an existing
            # call fact when a library supplement adds its return statements.
            if fact['kind'] == 'call_relation' and 'summary_id' not in alternative:
                alternative['return_ids'] = [f['id'] for f in facts
                    if f.get('function_id') == target and f.get('effect') == 'function_return']
            for segment in alternative.get('segments', []):
                segment['operation_ids'] = [f['id'] for f in facts
                    if f.get('function_id') == target and f['kind'] == 'operation'
                    and segment['start_order'] <= f['order'] < segment['end_order']]


def _integer_literal(value, unit=None):
    """Normalize Solidity units with exact rational arithmetic, never floats."""
    if not isinstance(value, str) or len(value) > 4096 or unit is not None and unit not in _UNITS:
        return None
    value = value.replace('_', '')
    exponent = re.search(r'[eE]([+-]?\d+)$', value)
    if exponent and (len(exponent.group(1)) > 5 or abs(int(exponent.group(1))) > 1024):
        return None
    try:
        number = Fraction(int(value, 16)) if value.startswith('0x') else Fraction(value)
        number *= _UNITS.get(unit, 1)
    except (ValueError, ZeroDivisionError):
        return None
    return number.numerator if number.denominator == 1 else None


def _type_fields(attributes):
    value = attributes.get('type', attributes.get('typeDescriptions', {}).get('typeString'))
    if isinstance(value, dict):
        value = value.get('typeString')
    if not isinstance(value, str):
        return {}
    integer = re.fullmatch(r'(u?int)(\d*)', value)
    if integer:
        bits = int(integer.group(2) or 256)
        if bits in range(8, 257, 8):
            return dict(type_family='unsigned_integer' if integer.group(1) == 'uint' else 'signed_integer', bits=bits)
    if value in {'bool', 'address', 'address payable', 'string', 'bytes'}:
        return dict(type_family={'bool': 'boolean', 'address payable': 'address'}.get(value, value))
    if re.fullmatch(r'bytes(?:[1-9]|[12]\d|3[0-2])', value):
        return dict(type_family='bytes')
    if value.startswith('mapping(') or value.startswith('mapping ('):
        return dict(type_family='mapping')
    if re.search(r'\[[0-9]*\]', value):
        return dict(type_family='array')
    return {}


def _compiler_context(record, aligned):
    file = aligned['files'][record.get('filename', 'contract.sol')]
    return copy.deepcopy(file.get('ast_validation', {}).get('compiler', dict(status='unknown', version=None)))


def _shared_symbol_types(facts):
    """Keep each symbol's observed type once; retain conflicting alternatives."""
    observed = defaultdict(dict)

    def collect(value):
        if isinstance(value, dict):
            if value.get('kind') == 'symbol' and 'type_family' in value:
                attributes = {key: value.pop(key) for key in ('type_family', 'bits', 'type_basis') if key in value}
                observed[value['id']][json.dumps(attributes, sort_keys=True)] = attributes
            for child in value.values():
                collect(child)
        elif isinstance(value, list):
            for child in value:
                collect(child)
    collect(facts)
    rows = []
    for symbol in sorted(observed, key=lambda key: int(key[1:])):
        alternatives = [observed[symbol][key] for key in sorted(observed[symbol])]
        rows.append(dict(id=symbol, **alternatives[0]) if len(alternatives) == 1 else
                    dict(id=symbol, types=alternatives, status='ambiguous'))
    return rows


class _LexicalExpression:
    """Parse a small explicit expression subset; unsupported syntax stays unknown.

    Tokens and identifier spellings are private to this parser. It only returns
    operators, builtin roles, normalized constants and opaque symbol IDs.
    """
    _tokens = re.compile(r'(?P<space>\s+)|(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)|'
                         r'(?P<string>"(?:\\[\s\S]|[^"\\])*"|\'(?:\\[\s\S]|[^\'\\])*\')|'
                         r'(?P<number>0x[\da-fA-F]+|\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?)|'
                         r'(?P<word>[A-Za-z_$][\w$]*)|'
                         r'(?P<op>\*\*|\+\+|--|==|!=|<=|>=|&&|\|\||<<=?|>>=?|[+*/%&|^!-]=?|[-=<>~])|'
                         r'(?P<punct>[()[\]{},.;:])|(?P<invalid>.)')
    _precedence = {'=': 1, '+=': 1, '-=': 1, '*=': 1, '/=': 1, '%=': 1,
                   '||': 2, '&&': 3, '|': 4, '^': 5, '&': 6, '==': 7, '!=': 7,
                   '<': 8, '>': 8, '<=': 8, '>=': 8, '<<': 9, '>>': 9,
                   '+': 10, '-': 10, '*': 11, '/': 11, '%': 11, '**': 12}

    def __init__(self, projection, path, start, end, code):
        self.projection, self.path, self.code = projection, path, code
        text = projection.aligned['files'][path]['source'][start:end]
        self.tokens = [(m.group(), start + m.start(), m.lastgroup) for m in self._tokens.finditer(text)
                       if m.lastgroup not in {'space', 'comment'}]
        self.cursor = 0

    def peek(self, ahead=0):
        position = self.cursor + ahead
        return self.tokens[position][0] if position < len(self.tokens) else None

    def take(self, expected=None):
        if self.cursor >= len(self.tokens) or expected is not None and self.peek() != expected:
            raise ValueError('Unsupported lexical expression')
        token = self.tokens[self.cursor]
        self.cursor += 1
        return token

    def parse(self, condition=False):
        if self.peek() == 'return':
            self.take()
        result = self.expression()
        if self.peek() == ';':
            self.take()
        if self.peek() is not None:
            raise ValueError('Unsupported lexical expression remainder')
        if condition and result.get('kind') == 'call' and result.get('arguments'):
            callee = result['callee']
            if callee.get('kind') == 'builtin' and callee.get('role') in {'require', 'assert', 'if', 'while'}:
                return result['arguments'][0]
        return result

    def expression(self, precedence=0, depth=0):
        if depth > 16:
            raise ValueError('Lexical expression nesting exceeds supported subset')
        token, offset, kind = self.take()
        if token in {'!', '~', '+', '-', '++', '--', 'delete'}:
            left = dict(kind='unary', operator=token, operand=self.expression(13, depth + 1))
            if token in {'++', '--'}:
                left['postfix'] = False
        elif token == '(':
            left = self.expression(0, depth + 1)
            self.take(')')
        elif kind == 'string':
            left = dict(kind='literal', literal_kind='string_literal')
        elif kind == 'number':
            unit = self.take()[0] if self.peek() in _UNITS else None
            value = _integer_literal(token, unit)
            left = (dict(kind='literal', literal_kind='integer', value=value) if value is not None
                    else dict(kind='literal', literal_kind='number'))
        elif token in {'true', 'false'}:
            left = dict(kind='literal', literal_kind='boolean', value=token == 'true')
        elif kind == 'word':
            # Simple variable declarations can occur in lexical write anchors.
            if re.fullmatch(r'(?:u?int\d*|bytes\d*|bool|address)', token) and self.peek() not in {'(', '.', '[', None}:
                token, offset, kind = self.take()
                if kind != 'word':
                    raise ValueError('Unsupported declaration')
            spelling = token + '.' + str(self.peek(1)) if self.peek() == '.' else ''
            if spelling in _BUILTIN_ROLES and not self.projection.lexical_shadowed(self.code, token):
                self.take('.')
                self.take()
                left = dict(kind='builtin', role=_BUILTIN_ROLES[spelling])
            elif token in (_BUILTIN_CALLS - {'blockhash'}) | {'if', 'while', 'address', 'bytes', 'string'}:
                left = dict(kind='builtin', role=token)
            elif token == 'now' and not self.projection.lexical_shadowed(self.code, token):
                left = dict(kind='builtin', role='block_timestamp')
            elif re.fullmatch(r'u?int\d*', token):
                left = dict(kind='builtin', role='unsigned_integer' if token.startswith('u') else 'signed_integer')
            else:
                left = self.projection.lexical_symbol(self.path, offset, self.code, token)
        else:
            raise ValueError('Unsupported lexical primary')
        while self.peek() in {'(', '[', '.', '{', '++', '--'}:
            operation = self.take()[0]
            if operation == '.':
                member, _, member_kind = self.take()
                if member_kind != 'word':
                    raise ValueError('Unsupported member')
                array_mutator = member in {'push', 'pop'} and left.get('type_family') in {'array', 'bytes'}
                left = dict(kind='member', base=left,
                    **({'role': 'array_' + member} if array_mutator else
                       {'role': {'value': 'call_value', 'gas': 'call_gas'}.get(member, member)}
                       if member in {'value', 'gas', 'call', 'send', 'transfer', 'delegatecall', 'callcode', 'staticcall', 'length', 'balance'}
                       else {'member_id': self.projection.ident('X', (self.path, member))}))
            elif operation == '[':
                index = self.expression(0, depth + 1)
                self.take(']')
                left = dict(kind='index', base=left, index=index)
            elif operation == '(':
                arguments = []
                while self.peek() != ')':
                    arguments.append(self.expression(0, depth + 1))
                    if self.peek() != ',':
                        break
                    self.take(',')
                self.take(')')
                left = dict(kind='call', callee=left, arguments=arguments)
            elif operation == '{':
                options = []
                while self.peek() != '}':
                    name = self.take()[0]
                    if name not in {'value', 'gas'}:
                        raise ValueError('Unsupported call option')
                    self.take(':')
                    options.append(dict(role='call_value' if name == 'value' else 'call_gas', operand=self.expression(0, depth + 1)))
                    if self.peek() != ',':
                        break
                    self.take(',')
                self.take('}')
                left = dict(kind='call_options', callee=left, options=options)
            else:
                left = dict(kind='unary', operator=operation, operand=left, postfix=True)
        while self.peek() in self._precedence and self._precedence[self.peek()] >= precedence:
            operator = self.take()[0]
            level = self._precedence[operator]
            right = self.expression(level if level == 1 or operator == '**' else level + 1, depth + 1)
            left = dict(kind='assignment' if level == 1 else 'binary', operator=operator, operands=[left, right])
        return left


def _local_selection(aligned, context, candidates, code, code_for_declaration, expanded_code_ids=()):
    """Keep root behavior, forward callees, and direct shared-state neighbors.

    A shared-state neighbor does not recursively import every other state it
    touches. Such transitive closure was the main source of oversized packets.
    """
    selected = select_context(context, [c['id'] for c in candidates])
    guards = {g['id']: g for g in selected['guards']}
    relations = {r['id']: r for r in selected['state_relations']}
    summaries = {s['id']: s for s in selected['summaries']}
    summary_by_code = {s['code_id']: s['id'] for s in summaries.values()}
    original_code = {c['id'] for c in selected['code'] if c['kind'] == 'declaration'}
    original_code.update(summary_by_code)
    choices = {}
    all_operations = {(path, a['id']): (code_for_declaration.get((path, a['declaration_id'])), a)
                      for path, file in aligned['files'].items() for a in file['index']['anchors']}
    for candidate in candidates:
        binding = selected['bindings'][candidate['id']]
        candidate_guards = [guards[g] for g in binding['guard_ids']]
        candidate_relations = [relations[r] for r in binding['state_relation_ids']]
        roots = {all_operations[(candidate['file'], anchor)][0] for anchor in candidate['anchor_ids']
                 if (candidate['file'], anchor) in all_operations} - {None}
        for report in aligned['risk_evidence']:
            if report['id'] not in candidate['record_ids']:continue
            for ref in report.get('source_pointers', []):
                roots.update(key for key,item in code.items() if item['file']==ref['file']
                             and item['start']<ref['end'] and ref['start']<item['end'])
        upstream=list(roots)
        while upstream:
            current=upstream.pop()
            callers={r['source_code_id'] for r in candidate_relations if r['kind']=='call_dependency'
                     and current in r['target_code_ids']}
            for caller in callers-roots:roots.add(caller);upstream.append(caller)
        full, libraries, neighbors = set(roots), set(), set()
        # Reachable execution is not asserted: retain every locally matched
        # call/modifier alternative, including ambiguous alternatives.
        pending = list(roots)
        while pending:
            current = pending.pop()
            targets = {a['code_id'] for g in candidate_guards if g['code_id'] == current
                       for a in g.get('alternatives', [])}
            targets.update(t for r in candidate_relations if r['kind'] == 'call_dependency'
                           and r['source_code_id'] == current for t in r['target_code_ids'])
            for target in targets:
                if target in summary_by_code and target not in roots:
                    if target not in libraries:
                        libraries.add(target)
                        pending.append(target)
                elif target not in full:
                    full.add(target)
                    pending.append(target)
        state_relations = [r for r in candidate_relations if r['kind'] == 'state_dependency'
                           and any(u['code_id'] in full | libraries for group in ('readers', 'writers') for u in r[group])]
        neighbors.update(u['code_id'] for r in state_relations for group in ('readers', 'writers') for u in r[group])
        # A sibling writer's modifier can protect the shared state even though
        # unrelated operations in that writer are not imported.
        modifier_pending = list(neighbors - full)
        while modifier_pending:
            current = modifier_pending.pop()
            for g in candidate_guards:
                if g['code_id'] != current:
                    continue
                for alternative in g.get('alternatives', []):
                    target = alternative['code_id']
                    if target not in full:
                        full.add(target)
                        modifier_pending.append(target)
        functions = full | libraries | neighbors
        state_refs = defaultdict(list)
        for relation in state_relations:
            for group in ('readers', 'writers'):
                for use in relation[group]:
                    state_refs[use['code_id']].extend(use['source_refs'])

        def touches_state(function, start, end):
            return any(start < ref['end'] and ref['start'] < end for ref in state_refs[function])

        chosen_calls = [r for r in candidate_relations if r['kind'] == 'call_dependency' and
                        (r['source_code_id'] in full | libraries or
                         r['source_code_id'] in neighbors and any(touches_state(r['source_code_id'], ref['start'], ref['end'])
                                                                  for ref in r['source_refs']))]
        functions.update(t for r in chosen_calls for t in r['target_code_ids'])
        # Follow the callees of the selected state-touching neighbor calls too.
        # This does not expand unrelated states or the neighbor's other calls.
        pending = [t for r in chosen_calls for t in r['target_code_ids']]
        expanded, call_ids = set(), {r['id'] for r in chosen_calls}
        while pending:
            target = pending.pop()
            if target in expanded:
                continue
            expanded.add(target)
            functions.add(target)
            if target in summary_by_code:
                libraries.add(target)
            else:
                full.add(target)
            pending.extend(a['code_id'] for g in candidate_guards if g['code_id'] == target
                           for a in g.get('alternatives', []))
            for relation in candidate_relations:
                if relation['kind'] == 'call_dependency' and relation['source_code_id'] == target:
                    if relation['id'] not in call_ids:
                        chosen_calls.append(relation)
                        call_ids.add(relation['id'])
                    pending.extend(relation['target_code_ids'])
        library_ids = {summary_by_code[f] for f in functions if f in summary_by_code}
        guard_ids = {g['id'] for g in candidate_guards if g['code_id'] in functions}
        relation_ids = {r['id'] for r in state_relations + chosen_calls}
        operation_keys = {key for key, (function, anchor) in all_operations.items()
                          if function in full or function in set(expanded_code_ids) & functions or (function in neighbors and
                                                  touches_state(function, anchor['start'], anchor['end']))}
        choices[candidate['id']] = dict(code_ids=functions, guard_ids=guard_ids,
            summary_ids=library_ids, state_relation_ids=relation_ids, operation_keys=operation_keys)
    unions = {field: set().union(*(choice[field] for choice in choices.values())) if choices else set()
              for field in ('code_ids', 'guard_ids', 'summary_ids', 'state_relation_ids', 'operation_keys')}
    selected['code'] = sorted((code[key] for key in unions['code_ids']),
                              key=lambda c: (c['file'], c['start'], c['end'], c['id']))
    selected['guards'] = sorted((guards[key] for key in unions['guard_ids']),
                                 key=lambda g: (g['source_refs'][0]['file'], g['source_refs'][0]['start'],
                                                g['source_refs'][0]['end'], g['kind'], g['id']))
    selected['summaries'] = sorted((summaries[key] for key in unions['summary_ids']),
                                    key=lambda s: (code[s['code_id']]['file'], code[s['code_id']]['start'],
                                                   code[s['code_id']]['end'], s['id']))
    selected['state_relations'] = sorted((relations[key] for key in unions['state_relation_ids']),
                                          key=lambda r: (r['source_refs'][0]['file'], r['source_refs'][0]['start'],
                                                         r['source_refs'][0]['end'], r['kind'], r['id']))
    def relevant_gap(gap):
        choice = choices[gap['candidate_id']]
        bound = [(field, target) for field, target in (
            ('state_relation_id', 'state_relation_ids'), ('guard_id', 'guard_ids'),
            ('summary_id', 'summary_ids')) if gap.get(field)]
        if bound:
            return all(gap[field] in choice[target] for field, target in bound)
        return not gap.get('source_refs') or any(ref.get('code_id') in choice['code_ids']
                                                for ref in gap['source_refs'])
    selected['missing'] = [gap for gap in selected['missing'] if relevant_gap(gap)]
    selected['bindings'] = {key: {field: sorted(values) for field, values in choice.items() if field != 'operation_keys'}
                            for key, choice in choices.items()}
    omitted = dict(omitted_context_function_count=len(original_code - unions['code_ids']),
                   omitted_context_operation_count=sum(function in original_code and key not in unions['operation_keys']
                                                       for key, (function, _) in all_operations.items()))
    return selected, choices, unions['operation_keys'], omitted


class _Projection:
    def __init__(self, aligned, context, candidates, labels, raw_record, expanded_code_ids=(), identity_maps=None):
        self.aligned, self.context, self.candidates = aligned, context, candidates
        self.labels, self.raw_record = labels, raw_record
        self.maps = defaultdict(dict)
        self.audit_maps = defaultdict(dict)
        for prefix, mapping in (identity_maps or {}).items():
            for identifier, original in mapping.items():
                key = original if isinstance(original,str) else json.dumps(original,sort_keys=True)
                self.maps[prefix][key] = identifier
                self.audit_maps[prefix][identifier] = copy.deepcopy(original)
        self.facts = {}
        self.origins = defaultdict(set)
        self.code = {c['id']: c for c in context['code'] if c['kind'] == 'declaration'}
        self.code_for_declaration = {(c['file'], c['declaration_id']): key for key, c in self.code.items()}
        self.selected, self.choices, chosen_operations, self.omitted = _local_selection(
            aligned, context, candidates, self.code, self.code_for_declaration, expanded_code_ids)
        self.raw_nodes = {}
        self.ast_units = {}
        self.unit_nodes = {}
        self.ast_ranges = {}
        self.masked = {}
        self.parentheses = {}
        self.state_at = {}
        self.ast_state_symbols = {}
        self.input_parameters = defaultdict(set)
        self.operations = {}
        # Immutable per-function source inventory; candidate permissions decide
        # how many of these indexed operations are currently available. Counts
        # neither certify parser completeness nor imply runtime reachability.
        self.operation_counts = defaultdict(int)
        self.expression_gaps = set()
        self.storage_bindings = {}
        self.local_bindings = {}
        self.lexical_loops = {}
        self.binding_types = {}
        self.state_types = {}
        self.positions = defaultdict(set)
        self.selected_code = {c['id'] for c in self.selected['code'] if c['kind'] == 'declaration'}
        self.selected_code.update(s['code_id'] for s in self.selected['summaries'])
        for guard in self.selected['guards']:
            self.selected_code.add(guard['code_id'])
            self.selected_code.update(a['code_id'] for a in guard.get('alternatives', []))
        for relation in self.selected['state_relations']:
            if relation['kind'] == 'call_dependency':
                self.selected_code.add(relation['source_code_id'])
                self.selected_code.update(relation['target_code_ids'])
        for path, file in aligned['files'].items():
            index = file['index']
            self.masked[path] = _mask(file['source'])
            self.parentheses[path] = _pairs(self.masked[path], '(', ')')
            self.raw_nodes[path] = {n.get('id'): n for n, _ in _ast_walk(index.get('compiler_ast', {}))
                                    if type(n.get('id')) is int}
            self.ast_ranges[path] = {n['id']: n for n in index.get('ast_nodes', [])}
            wrapper = index.get('compiler_ast') or {}
            self.ast_units[path] = wrapper.get('provenance', {}).get('compilation_id', path)
            for key, node in self.raw_nodes[path].items():
                if key in self.ast_ranges[path]:
                    self.unit_nodes[self.ast_key(path, key)] = node
            self.ident('P', path)
            for anchor in index['anchors']:
                code = self.code_for_declaration.get((path, anchor['declaration_id']))
                self.operation_counts[code] += 1
                if (path, anchor['id']) in chosen_operations:
                    self.operations[(path, anchor['id'])] = anchor
                # Reserve source ordinals even for summary-only operations so
                # later expansion never renumbers an existing fact.
                if code in self.selected_code:
                    self.positions[code].add(anchor['start'])
        for code in sorted(self.selected_code, key=lambda c: (self.code[c]['file'], self.code[c]['start'],
                                                              self.code[c]['end'], c)):
            self.ident('F', code)
        for group in ('guards', 'state_relations'):
            for item in self.selected[group]:
                if group=='state_relations':self.ident('D',item['id'])
                refs = list(item.get('source_refs', []))
                if group == 'guards':
                    for alternative in item.get('alternatives', []):
                        refs.extend(s['source_ref'] for s in alternative['segments'])
                for ref in refs:
                    if ref.get('code_id') in self.selected_code:
                        self.positions[ref['code_id']].update([ref['start'], ref['end']])
        for summary in self.selected['summaries']:
            for effect in summary['conditional_effects']:
                for ref in effect['source_refs']:
                    self.positions[summary['code_id']].add(ref['start'])
        for relation in self.selected['state_relations']:
            if relation['kind'] != 'state_dependency':
                continue
            state = relation['state']
            symbol = self.ident('V', ('state', state['id']))
            for ref in relation['source_refs']:
                self.state_at[(ref['file'], ref['start'])] = symbol
            ref = state['source_ref']
            text = self.masked[ref['file']][ref['start']:ref['end']]
            declared_type = re.match(r'\s*((?:u?int\d*|address(?:\s+payable)?|bool|bytes\d*|string)\b(?:\s*\[[^\]]*\])*)', text)
            self.state_types[symbol] = (dict(type_family='mapping') if re.match(r'\s*mapping\b', text) else
                                       _type_fields({'type': declared_type[1]}) if declared_type else {})
            for node in self.ast_ranges[ref['file']].values():
                if node['kind'] == 'VariableDeclaration' and ref['start'] <= node['start'] < ref['end']:
                    self.ast_state_symbols[self.ast_key(ref['file'], node['id'])] = symbol
        self.ordered_positions = {code: sorted(positions) for code, positions in self.positions.items()}

    def ident(self, prefix, original):
        key = original if isinstance(original, str) else json.dumps(original, sort_keys=True)
        if key not in self.maps[prefix]:
            value = prefix + str(len(self.maps[prefix]) + 1)
            self.maps[prefix][key] = value
            self.audit_maps[prefix][value] = original
        return self.maps[prefix][key]

    def add(self, prefix, original, fact, origins=()):
        key = self.ident(prefix, original)
        self.facts[key] = dict(id=key, **fact)
        self.origins[key].update(origins)
        return key

    def order(self, code, offset):
        # Ordinals refer to source positions only, never a claimed execution path.
        return sum(position < offset for position in self.ordered_positions.get(code, []))

    def function(self, code):
        return self.ident('F', code)

    def operation_id(self, path, anchor):
        return self.ident('O', (path, anchor))

    def control_path(self, code, start, end):
        selected = {g['id'] for g in self.selected['guards']}
        return [dict(guard_id=self.ident('G', frame['guard_id']), branch=frame['branch'])
                for frame in self.context.get('control_scopes', {}).get(code, [])
                if frame['body_start'] <= start and end <= frame['body_end']
                and frame['guard_id'] in selected]

    @staticmethod
    def expression_symbols(expression):
        if isinstance(expression, dict):
            found = {expression['id']} if expression.get('kind') == 'symbol' else set()
            found.update(expression.get('symbol_ids', []))
            return found | set().union(*(_Projection.expression_symbols(v) for v in expression.values()))
        if isinstance(expression, list):
            return set().union(*(_Projection.expression_symbols(v) for v in expression))
        return set()

    @staticmethod
    def written_symbols(expression):
        def lhs(value):
            if not isinstance(value, dict):
                return set()
            if value.get('kind') == 'symbol':
                return {value['id']}
            if value.get('kind') in {'index', 'member'}:
                return lhs(value.get('base'))
            if value.get('kind') == 'tuple':
                return set().union(*(lhs(v) for v in value.get('operands', [])))
            return set()
        if isinstance(expression, list):
            return set().union(*(_Projection.written_symbols(v) for v in expression))
        if not isinstance(expression, dict):
            return set()
        written = set().union(*(_Projection.written_symbols(v) for v in expression.values()))
        if expression.get('kind') == 'assignment':
            written.update(lhs(expression.get('operands', [{}])[0]))
        if expression.get('kind') == 'unary' and expression.get('operator') in {'++', '--', 'delete'}:
            written.update(lhs(expression.get('operand')))
        return written

    def result_symbol_relation(self, operation, guard, condition):
        anchor = self.operations[operation]
        call = self.facts[self.operation_id(*operation)]
        symbols = set(call.get('result_binding', {}).get('symbol_ids', [])) & self.expression_symbols(condition)
        if not symbols:
            return {}
        path = operation[0]
        writes = []
        for key, potential in self.operations.items():
            if (key[0] == path and potential['declaration_id'] == anchor['declaration_id']
                    and potential['kind'] in {'write', 'state_write'}
                    and anchor['end'] <= potential['start'] < guard['source_refs'][0]['start']):
                fact = self.facts[self.operation_id(*key)]
                if symbols & self.written_symbols(fact['expression']):
                    writes.append((potential['start'], fact['id']))
        # This is a syntactic occurrence/write inventory, not SSA or a path
        # proof. Conditional writes retain their own control_path separately.
        return dict(result_symbol_ids=sorted(symbols), value_relation='symbol_identity_only',
                    intervening_write_ids=[key for _, key in sorted(writes)])

    def ast_key(self, path, identifier):
        return ('ast', self.ast_units.get(path, path), identifier)

    def block_ids(self, path, start, end):
        return [self.ident('B', (path, block['start'], block['end']))
                for block in self.aligned['files'][path]['index']['blocks']
                if block['start'] <= start and end <= block['end']]

    def lexical_shadowed(self, code, name):
        source = self.code[code]
        text = self.masked[source['file']][source['start']:source['end']]
        return bool(re.search(r'\b(?:u?int\d*|address|bool|bytes\d*|string)\s+' + re.escape(name) + r'\b', text))

    def lexical_symbol(self, path, offset, code, name):
        state = self.state_at.get((path, offset))
        if code not in self.local_bindings:
            declaration = self.code[code]
            bindings = []
            for node in self.ast_ranges[path].values():
                if node['kind'] == 'VariableDeclaration' and declaration['start'] <= node['start'] < declaration['end']:
                    attrs = _attrs(self.raw_nodes[path].get(node['id'], {}))
                    if isinstance(attrs.get('name'), str):
                        key = self.ast_key(path, node['id'])
                        bindings.append((attrs['name'], node['start'], node['end'], key))
                        self.binding_types[key] = dict(_type_fields(attrs), type_basis='compiler_ast')
            text = self.masked[path][declaration['start']:declaration['end']]
            for match in re.finditer(r'\b((?:u?int\d*|address|bool|bytes\d*|string|[A-Z][\w$]*)(?:\s*\[[^\]]*\])*)\s+'
                                     r'(?:(?:memory|storage|calldata|payable)\s+)*([A-Za-z_$][\w$]*)', text):
                position = declaration['start'] + match.start(2)
                if not any(a <= position < b for _, a, b, _ in bindings):
                    key = ('lexical_declaration', code, position)
                    bindings.append((match.group(2), position, position + len(match.group(2)), key))
                    self.binding_types[key] = dict(_type_fields({'type': match[1]}), type_basis='lexical_declaration')
            self.local_bindings[code] = bindings
        eligible = [(self.local_scope(path, code, start), start, key) for declared, start, _, key in self.local_bindings[code]
                    if declared == name and start <= offset and
                    self.local_scope(path, code, start)[0] <= offset < self.local_scope(path, code, start)[1]]
        key = min(eligible, key=lambda item: (item[0][1] - item[0][0], -item[1]))[2] if eligible else (
            'unresolved', code, name, self.local_scope(path, code, offset))
        if eligible:
            state = None
        metadata = (dict(self.state_types.get(state, {}), type_basis='lexical_declaration') if state
                    else self.binding_types.get(key, {}))
        return dict(kind='symbol', id=state or self.ident('V', key),
                    role='state' if state else 'unknown_symbol',
                    **dict({'type_family': 'unknown', 'type_basis': 'unknown'}, **metadata))

    def for_headers(self, path, code):
        """Source header slots work for both compact and legacy compiler ASTs."""
        if code in self.lexical_loops:
            return self.lexical_loops[code]
        declaration, masked = self.code[code], self.masked[path]
        parens, braces = _pairs(masked, '(', ')'), _pairs(masked)
        loops = []
        for match in re.finditer(r'\bfor\s*\(', masked[declaration['start']:declaration['end']]):
            start = declaration['start'] + match.start()
            opening = declaration['start'] + match.end() - 1
            close = parens.get(opening)
            if close is None:
                continue
            depth, separators = 0, []
            for pos in range(opening + 1, close - 1):
                char = masked[pos]
                if char in '([{':
                    depth += 1
                elif char in ')]}':
                    depth -= 1
                elif char == ';' and depth == 0:
                    separators.append(pos)
            if len(separators) != 2:
                continue
            body = close
            while body < declaration['end'] and masked[body].isspace():
                body += 1
            end = braces.get(body)
            if end is None:
                semicolon = masked.find(';', body, declaration['end'])
                end = semicolon + 1 if semicolon >= 0 else close
            loops.append(dict(start=start, initial_start=opening + 1, initial_end=separators[0],
                              condition_start=separators[0] + 1, condition_end=separators[1], end=end))
        self.lexical_loops[code] = loops
        return loops

    def local_scope(self, path, code, position):
        declaration = self.code[code]
        for loop in self.for_headers(path, code):
            if loop['initial_start'] <= position < loop['initial_end']:
                # This is the syntactically certain region, not a claim about
                # Solidity's version-dependent lifetime outside the loop.
                return loop['start'], loop['end']
        body = self.masked[path].find('{', declaration['start'], declaration['end'])
        if position < body:
            return declaration['start'], declaration['end']
        scopes = [(b['start'], b['end']) for b in self.aligned['files'][path]['index']['blocks']
                  if body <= b['start'] <= position < b['end'] <= declaration['end']]
        return min(scopes, key=lambda pair: pair[1] - pair[0]) if scopes else (declaration['start'], declaration['end'])

    def result_binding(self, path, anchor, code):
        # The existing lexical source index omits tuple-declaration assignments.
        # Retain their observed return destination without claiming dominance.
        # A concrete compiler LHS reference takes priority over lexical names,
        # including assignments to variables declared in an earlier statement.
        assignments = [n for n in self.ast_ranges[path].values() if n['kind'] in {'Assignment', 'VariableDeclarationStatement'}
                       and n['start'] <= anchor['start'] and anchor['end'] <= n['end']]
        for node in sorted(assignments, key=lambda n: n['end'] - n['start']):
            raw = self.raw_nodes[path].get(node['id'], {})
            children = raw.get('children', [])
            if node['kind'] == 'VariableDeclarationStatement':
                targets, rhs = self.initializer_parts(path, raw)
            else:
                lhs = raw.get('leftHandSide', children[0] if children else {})
                targets = lhs.get('components', lhs.get('children', [])) if _node_kind(lhs) == 'TupleExpression' else [lhs]
                rhs = raw.get('rightHandSide', children[1] if len(children) > 1 else {})
            rhs_range = self.ast_ranges[path].get(rhs.get('id'), {}) if isinstance(rhs, dict) else {}
            if (rhs_range.get('start'), rhs_range.get('end')) != (anchor['start'], anchor['end']):
                return dict(status='used_in_expression', symbol_ids=[])
            slots = []
            for position, target in enumerate(targets):
                if target is None:
                    continue
                symbol = self.ast_expression(path, target, code)
                if symbol.get('kind') == 'symbol':
                    slots.append(dict(index=position, symbol_id=symbol['id']))
            if slots:
                return dict(status='assigned', symbol_ids=[s['symbol_id'] for s in slots], slots=slots)
        masked = self.masked[path]
        start = max(masked.rfind(';', self.code[code]['start'], anchor['start']),
                    masked.rfind('{', self.code[code]['start'], anchor['start']),
                    masked.rfind('}', self.code[code]['start'], anchor['start'])) + 1
        prefix = masked[start:anchor['start']]
        tuple_assignment = re.fullmatch(r'\s*\(\s*bool\s+([A-Za-z_$][\w$]*)\s*,[^)]*\)\s*=\s*', prefix)
        assignment = tuple_assignment or re.fullmatch(r'\s*(?:bool\s+)?([A-Za-z_$][\w$]*)\s*=\s*', prefix)
        if assignment:
            symbol = self.lexical_symbol(path, start + assignment.start(1), code, assignment.group(1))['id']
            # Use compiler declaration identity when it is actually available.
            for node in self.ast_ranges[path].values():
                if node['kind'] == 'VariableDeclaration' and start <= node['start'] < anchor['start']:
                    attrs = _attrs(self.raw_nodes[path].get(node['id'], {}))
                    if attrs.get('name') == assignment.group(1):
                        symbol = self.ident('V', self.ast_key(path, node['id']))
            return dict(status='assigned', symbol_ids=[symbol])
        return dict(status='discarded' if not prefix.strip() else 'used_in_expression', symbol_ids=[])

    def condition_span(self,path,start,end,code):
        """The actual predicate, excluding require messages and for init/step."""
        masked=self.masked[path]
        if re.match(r'for\s*\(',masked[start:end]):
            loop = next((item for item in self.for_headers(path, code) if item['start'] == start), None)
            return None if loop is None else (loop['condition_start'],loop['condition_end'])
        head=re.match(r'(require|assert|if|while)\s*\(',masked[start:end])
        if not head:return start,end
        opening=start+head.end()-1;close=self.parentheses[path].get(opening)
        if close is None:return None
        finish=close-1
        if head[1] in {'require','assert'}:
            depth=0
            for position in range(opening+1,finish):
                char=masked[position]
                if char in '([{':depth+=1
                elif char in ')]}':depth-=1
                elif char==',' and depth==0:
                    finish=position;break
        return (opening+1,finish) if masked[opening+1:finish].strip() else None

    def expression(self, path, start, end, code, condition=False):
        if condition:
            span=self.condition_span(path,start,end,code)
            if span is None:
                self.expression_gaps.add(code)
                return dict(kind='unknown_expression')
            start,end=span
            if not self.masked[path][start:end].strip():
                return dict(kind='literal', literal_kind='boolean', value=True)
        expression_kinds = {'BinaryOperation', 'UnaryOperation', 'Assignment', 'VariableDeclarationStatement', 'FunctionCall',
                            'IndexAccess', 'MemberAccess', 'Identifier', 'Literal', 'Conditional',
                            'TupleExpression', 'ElementaryTypeNameExpression', 'FunctionCallOptions'}
        nodes = [n for n in self.ast_ranges[path].values()
                 if n['kind'] in expression_kinds and start <= n['start'] and n['end'] <= end
                 and n['id'] in self.raw_nodes[path]]
        if nodes:
            node = max(nodes, key=lambda n: (n['end'] - n['start'], -n['start']))
            raw = self.raw_nodes[path][node['id']]
            if condition and _node_kind(raw) == 'FunctionCall':
                children = raw.get('children', [])
                callee = raw.get('expression') or (children[0] if children else {})
                name = _attrs(callee).get('name', _attrs(callee).get('value'))
                args = raw.get('arguments', children[1:])
                if name in {'require', 'assert'} and args:
                    raw = args[0]
            return self.ast_expression(path, raw, code)
        try:
            return _LexicalExpression(self, path, start, end, code).parse(condition)
        except (ValueError, RecursionError):
            pass
        text = self.masked[path][start:end]
        self.expression_gaps.add(code)
        operators = [m.group() for m in re.finditer(r'\*\*|\+\+|--|==|!=|<=|>=|&&|\|\||<<=?|>>=?|[+*/%&|^!-]=?|[-=<>~]', text)]
        operators = sorted(set(operators) & _OPERATORS)
        roles = sorted({role for spelling, role in _BUILTIN_ROLES.items()
                        if re.search(r'\b' + re.escape(spelling).replace(r'\.', r'\s*\.\s*') + r'\b', text)})
        symbols = []
        for token in re.finditer(r'\b[A-Za-z_$][\w$]*\b', text):
            name, offset = token.group(), start + token.start()
            if name in _GUARD_KINDS | _BUILTIN_CALLS | {'return', 'true', 'false', 'msg', 'block', 'tx'}:
                continue
            symbol = self.lexical_symbol(path, offset, code, name)['id']
            if symbol not in symbols:
                symbols.append(symbol)
        return dict(kind='lexical_features', operators=operators, roles=roles,
                    symbol_ids=symbols, structure='unverified')

    def initializer_parts(self, path, node):
        children = node.get('children', [])
        if 'declarations' in node:
            return node['declarations'], node.get('initialValue')
        assignments = _attrs(node).get('assignments')
        declarations = ([self.raw_nodes[path].get(key) if key is not None else None for key in assignments]
                        if isinstance(assignments, list) else [n for n in children if _node_kind(n) == 'VariableDeclaration'])
        rhs = children[-1] if children and _node_kind(children[-1]) != 'VariableDeclaration' else None
        return declarations, rhs

    def ast_expression(self, path, node, code, depth=0):
        if depth > 16 or not isinstance(node, dict):
            self.expression_gaps.add(code)
            return dict(kind='unknown_expression')
        kind, attrs = _node_kind(node), _attrs(node)
        children = [c for c in node.get('children', []) if isinstance(c, dict)]
        convert = lambda child: self.ast_expression(path, child, code, depth + 1)
        if kind == 'VariableDeclarationStatement':
            targets, rhs = self.initializer_parts(path, node)
            operands = [convert(t) if t is not None else dict(kind='omitted') for t in targets]
            lhs = operands[0] if len(operands) == 1 else dict(kind='tuple', operands=operands)
            return dict(kind='assignment', operator='=', operands=[lhs, convert(rhs)])
        if kind == 'VariableDeclaration':
            state = self.ast_state_symbols.get(self.ast_key(path, node.get('id')))
            return dict(kind='symbol', id=state or self.ident('V', self.ast_key(path, node.get('id'))),
                        role='state' if attrs.get('stateVariable') else
                             'parameter' if self.ast_key(path, node.get('id')) in self.input_parameters[code] else 'local',
                        **dict({'type_family': 'unknown'}, **_type_fields(attrs)), type_basis='compiler_ast')
        if kind in {'BinaryOperation', 'Assignment'}:
            left = node.get('leftExpression', node.get('leftHandSide', children[0] if children else {}))
            right = node.get('rightExpression', node.get('rightHandSide', children[1] if len(children) > 1 else {}))
            return dict(kind='assignment' if kind == 'Assignment' else 'binary',
                        operator=_choice(attrs.get('operator'), _OPERATORS), operands=[convert(left), convert(right)],
                        **_type_fields(attrs))
        if kind == 'UnaryOperation':
            return dict(kind='unary', operator=_choice(attrs.get('operator'), _OPERATORS),
                        operand=convert(node.get('subExpression', children[0] if children else {})),
                        postfix=not attrs['prefix'] if type(attrs.get('prefix')) is bool else None,
                        **_type_fields(attrs))
        if kind == 'Identifier':
            ref = attrs.get('referencedDeclaration')
            key=(path,code)
            if key not in self.storage_bindings:
                from contract_evidence.compiler.evidence_storage import storage_aliases
                declaration=self.code.get(code,{})
                definitions=[n for n in self.ast_ranges[path].values()
                    if n['kind'] in ('FunctionDefinition','ModifierDefinition')
                    and (n['start'],n['end'])==(declaration.get('start'),declaration.get('end'))]
                raw=self.raw_nodes[path].get(definitions[0]['id'],{}) if len(definitions)==1 else {}
                self.storage_bindings[key]=storage_aliases(raw,self.raw_nodes[path])
            binding=self.storage_bindings[key].get(ref)
            if binding and self.ast_ranges[path].get(node.get('id'),{}).get('start',-1)>=binding[1]:
                return convert(binding[0])
            name = attrs.get('name', attrs.get('value'))
            target = self.unit_nodes.get(self.ast_key(path, ref), self.raw_nodes[path].get(ref, {}))
            if name=='this' and (not target or _node_kind(target)=='ContractDefinition'):
                return dict(kind='builtin',role='current_contract')
            builtin = hash_builtin_role(node, target, index=self.aligned['files'][path]['index'])
            if builtin:
                return dict(kind='builtin', role=builtin)
            if (not target and name in _BUILTIN_CALLS - {'blockhash'}
                    and (name not in ('assert','require') or self.rollback_builtin(path,node,target))):
                return dict(kind='builtin', role=name)
            if not target and name == 'now':
                return dict(kind='builtin', role='block_timestamp')
            if type(ref) is not int or ref < 0:
                if code is None:return dict(kind='unknown_expression')
                normalized = self.ast_ranges[path].get(node.get('id'))
                if normalized:
                    return dict(self.lexical_symbol(path, normalized['start'], code, name), **_type_fields(attrs))
            state = self.ast_state_symbols.get(self.ast_key(path, ref))
            symbol = state or self.ident('V', self.ast_key(path, ref) if type(ref) is int and ref >= 0
                                        else ('unresolved', code, name))
            return dict(kind='symbol', id=symbol,
                        role='state' if state or _attrs(target).get('stateVariable') else
                             'parameter' if self.ast_key(path, ref) in self.input_parameters[code] else 'referenced_symbol',
                        **dict({'type_family': 'unknown'}, **(_type_fields(attrs) or _type_fields(_attrs(target)))),
                        type_basis='compiler_ast')
        if kind == 'MemberAccess':
            base = node.get('expression', children[0] if children else {})
            target = self.unit_nodes.get(self.ast_key(path, attrs.get('referencedDeclaration')))
            builtin = hash_builtin_role(node, target, index=self.aligned['files'][path]['index'])
            if builtin:
                return dict(kind='builtin', role=builtin)
            member = attrs.get('memberName', attrs.get('member_name'))
            base_attrs = _attrs(base)
            base_name = base_attrs.get('name', base_attrs.get('value'))
            spelling = str(base_name) + '.' + str(member)
            if (spelling in _BUILTIN_ROLES and
                    _node_kind(self.raw_nodes[path].get(base_attrs.get('referencedDeclaration'), {})) != 'VariableDeclaration'):
                return dict(kind='builtin', role=_BUILTIN_ROLES[spelling])
            special = {'value': 'call_value', 'gas': 'call_gas', 'call': 'call', 'send': 'send',
                       'transfer': 'transfer', 'delegatecall': 'delegatecall', 'callcode': 'callcode',
                       'staticcall': 'staticcall', 'length': 'length', 'balance': 'balance'}
            result = dict(kind='member', base=convert(base))
            base_type = base_attrs.get('type', base_attrs.get('typeDescriptions', {}).get('typeString', ''))
            if (member in {'push', 'pop'} and isinstance(base_type, str)
                    and re.search(r'(?:\[\]|\bbytes)\s+storage\b', base_type)):
                result['role'] = 'array_' + member
            elif attrs.get('referencedDeclaration') in self.raw_nodes[path]:
                result['member_id'] = self.ident('X', (path, member))
            elif member in special:
                result['role'] = special[member]
            else:
                result['member_id'] = self.ident('X', (path, member))
            return result
        if kind == 'IndexAccess':
            return dict(kind='index', base=convert(node.get('baseExpression', children[0] if children else {})),
                        index=convert(node.get('indexExpression', children[1] if len(children) > 1 else {})), **_type_fields(attrs))
        if kind == 'FunctionCall':
            callee = node.get('expression', children[0] if children else {})
            args = node.get('arguments', children[1:])
            return dict(kind='type_conversion' if attrs.get('type_conversion') or attrs.get('kind') == 'typeConversion' else 'call',
                        callee=convert(callee), arguments=[convert(a) for a in args])
        if kind == 'FunctionCallOptions':
            names=node.get('names');options=node.get('options');callee=node.get('expression')
            if (isinstance(names,list) and isinstance(options,list) and len(names)==len(options)
                    and all(isinstance(n,str) and n in ('value','gas') for n in names)
                    and len(names)==len(set(names))
                    and isinstance(callee,dict) and all(isinstance(n,dict) for n in options)):
                roles={'value':'call_value','gas':'call_gas'}
                return dict(kind='call_options',callee=convert(callee),
                            options=[dict(role=roles[n],operand=convert(v)) for n,v in zip(names,options)])
            self.expression_gaps.add(code)
            return dict(kind='unknown_expression')
        if kind == 'Literal':
            value = attrs.get('value', '')
            literal_kind = attrs.get('kind', attrs.get('token', ''))
            type_name = attrs.get('type', attrs.get('typeDescriptions', {}).get('typeString', ''))
            if literal_kind == 'bool' or value in {'true', 'false'}:
                return dict(kind='literal', literal_kind='boolean', value=value == 'true')
            if type_name == 'address':
                return dict(kind='literal', literal_kind='address_literal')
            numeric_type = isinstance(type_name, str) and bool(re.fullmatch(r'(?:int_const -?\d+|rational_const -?\d+ / \d+)', type_name))
            if (literal_kind in {'number', 'rational'} or numeric_type) and isinstance(value, str):
                integer = _integer_literal(value, attrs.get('subdenomination'))
                if integer is not None:
                    return dict(kind='literal', literal_kind='integer', value=integer)
                self.expression_gaps.add(code)
                return dict(kind='literal', literal_kind='number')
            return dict(kind='literal', literal_kind='string_literal')
        if kind == 'Conditional':
            operands = [node.get('condition'), node.get('trueExpression'), node.get('falseExpression')]
            return dict(kind='conditional', operands=[convert(n) for n in (children or operands)])
        if kind == 'TupleExpression':
            return dict(kind='tuple', operands=[convert(n) for n in node.get('components', children)])
        if kind in {'ElementaryTypeNameExpression', 'ElementaryTypeName'}:
            typename = node.get('typeName', {})
            typename = typename.get('name', '') if isinstance(typename, dict) else typename
            name = attrs.get('value', attrs.get('name', typename))
            match = re.fullmatch(r'(u?int)(\d*)', str(name))
            if match:
                return dict(kind='builtin', role='unsigned_integer' if match.group(1) == 'uint' else 'signed_integer',
                            bits=int(match.group(2) or 256))
            if name in {'address', 'bool', 'string', 'bytes'}:
                return dict(kind='builtin', role='boolean' if name == 'bool' else name)
            fixed_bytes = re.fullmatch(r'bytes([1-9]|[12]\d|3[0-2])', str(name))
            if fixed_bytes:
                return dict(kind='builtin', role='bytes', bits=8 * int(fixed_bytes.group(1)))
        self.expression_gaps.add(code)
        return dict(kind='unknown_expression')

    def current_call_value_shape(self, path, raw):
        """Certify one modern, stateless, exact-forward entry from full source.

        AST shape alone cannot detect a truncated upstream export. The final
        whole-source grammar is a coverage veto: it admits only the same tiny
        compiler-bound shape, including every token outside its expressions.
        It is not a lexical substitute for missing compiler/native bindings.
        """
        if len(self.aligned['files']) != 1 or len(self.code) != 1 or self.raw_record.get('dependencies'):
            return {}
        index = self.aligned['files'][path]['index']
        wrapper = index.get('compiler_ast') or {}
        root = wrapper.get('ast', {})
        ranges = self.ast_ranges[path]
        root_range = ranges.get(root.get('id'), {})
        if (root.get('nodeType') != 'SourceUnit' or root_range.get('start') != 0
                or self.masked[path][root_range.get('end', 0):].strip()
                or not isinstance(root.get('nodes'), list)):
            return {}
        nodes = list(_ast_walk(root))
        ids = [node.get('id') for node, _ in nodes]
        if (len(nodes) > 64 or any(type(key) is not int for key in ids) or len(set(ids)) != len(ids)
                or any(node['id'] not in ranges and not (node.get('nodeType') == 'ParameterList'
                    and node.get('parameters') == [] and node.get('src', '').split(':')[1:2] == ['0'])
                    for node, _ in nodes)):
            return {}
        top = root['nodes']
        if any(not isinstance(node, dict) for node in top):
            return {}
        contracts = [n for n in top if n.get('nodeType') == 'ContractDefinition']
        if (len(contracts) != 1 or any(n.get('nodeType') not in ('ContractDefinition', 'PragmaDirective')
                for n in top) or any(n.get('nodeType') == 'PragmaDirective'
                and (n.get('literals') or [None])[0] != 'solidity' for n in top)):
            return {}
        contract = contracts[0]
        if (contract.get('contractKind') != 'contract' or contract.get('baseContracts') != []
                or contract.get('linearizedBaseContracts') != [contract['id']]
                or contract.get('nodes') != [raw] or raw.get('nodeType') != 'FunctionDefinition'
                or raw.get('kind') != 'function' or raw.get('stateMutability') != 'payable'
                or raw.get('visibility') not in ('public', 'external') or raw.get('modifiers') != []
                or raw.get('returnParameters', {}).get('parameters') != []):
            return {}
        parameters = raw.get('parameters', {}).get('parameters')
        if (not isinstance(parameters, list) or len(parameters) != 1
                or parameters[0].get('nodeType') != 'VariableDeclaration'
                or parameters[0].get('typeDescriptions', {}).get('typeString') != 'address payable'):
            return {}
        parameter = parameters[0]
        body = raw.get('body')
        statements = body.get('statements') if isinstance(body, dict) else None
        if not isinstance(statements, list) or len(statements) not in (1, 2):
            return {}
        prefix = suffix = ''
        if len(statements) == 1 and statements[0].get('nodeType') == 'ExpressionStatement':
            call = statements[0].get('expression', {})
        elif len(statements) == 2 and statements[0].get('nodeType') == 'VariableDeclarationStatement':
            declarations = statements[0].get('declarations', [])
            if (len(declarations) != 2 or not isinstance(declarations[0], dict) or declarations[1] is not None
                    or declarations[0].get('typeDescriptions', {}).get('typeString') != 'bool'
                    or declarations[0].get('stateVariable') is not False):
                return {}
            result = declarations[0]
            call = statements[0].get('initialValue', {})
            check = statements[1].get('expression', {})
            args = check.get('arguments', [])
            if (statements[1].get('nodeType') != 'ExpressionStatement' or check.get('nodeType') != 'FunctionCall'
                    or not self.rollback_builtin(path, check.get('expression', {}))
                    or check.get('expression', {}).get('name') != 'require' or len(args) not in (1, 2)
                    or args[0].get('nodeType') != 'Identifier' or args[0].get('referencedDeclaration') != result['id']
                    or len(args) == 2 and (args[1].get('nodeType'), args[1].get('kind')) != ('Literal', 'string')):
                return {}
            prefix = r'\(\s*bool\s+' + re.escape(result['name']) + r'\s*,\s*\)\s*=\s*'
            suffix = r'\s*require\s*\(\s*' + re.escape(result['name']) + (r'\s*,\s*' if len(args) == 2 else r'\s*') + r'\)\s*;'
        else:
            return {}
        options = call.get('expression', {})
        member = options.get('expression', {})
        receiver = member.get('expression', {})
        amounts = options.get('options', [])
        args = call.get('arguments', [])
        if (call.get('nodeType') != 'FunctionCall' or options.get('nodeType') != 'FunctionCallOptions'
                or options.get('names') != ['value'] or not isinstance(amounts, list) or len(amounts) != 1
                or not isinstance(amounts[0], dict)
                or member.get('nodeType') != 'MemberAccess' or member.get('memberName') != 'call'
                or receiver.get('nodeType') != 'Identifier' or receiver.get('referencedDeclaration') != parameter['id']
                or receiver.get('typeDescriptions', {}).get('typeString') != 'address payable'
                or amounts[0].get('nodeType') != 'MemberAccess' or amounts[0].get('memberName') != 'value'
                or amounts[0].get('expression', {}).get('typeDescriptions', {}).get('typeString') != 'msg'
                or amounts[0].get('expression', {}).get('name') != 'msg'
                or len(args) != 1 or (args[0].get('nodeType'), args[0].get('kind')) != ('Literal', 'string')):
            return {}
        name = re.escape(parameter['name'])
        grammar = (r'\s*(?:pragma\s+solidity\s+[^;{}]+;\s*)?contract\s+' + re.escape(contract['name'])
            + r'\s*\{\s*function\s+' + re.escape(raw['name']) + r'\s*\(\s*address\s+payable\s+' + name
            + r'\s*\)\s+' + raw['visibility'] + r'\s+payable\s*\{\s*' + prefix + name
            + r'\s*\.\s*call\s*\{\s*value\s*:\s*msg\s*\.\s*value\s*\}\s*\(\s*\)\s*;'
            + suffix + r'\s*\}\s*\}\s*')
        return dict(current_call_value_shape='single_entry_exact_forward') if re.fullmatch(grammar, self.masked[path]) else {}

    def build_functions_and_operations(self):
        reference_codes = set().union(*(self.choices[c['id']]['code_ids']
            for c in self.candidates if c['category'] == 'SWC-109'))
        for code_id in sorted(self.selected_code, key=lambda c: self.function(c)):
            code = self.code[code_id]
            header = self.masked[code['file']][code['start']:code['end']].split('{', 1)[0]
            visibility = next((value for value in ('external', 'public', 'internal', 'private')
                               if re.search(r'\b' + value + r'\b', header)), 'unknown')
            kind = {'FunctionDefinition': 'function', 'ModifierDefinition': 'modifier'}.get(
                code['declaration_kind'], code['declaration_kind'])
            definitions = [n for n in self.ast_ranges[code['file']].values()
                           if n['kind'] in ('FunctionDefinition', 'ModifierDefinition')
                           and (n['start'], n['end']) == (code['start'], code['end'])]
            raw = self.raw_nodes[code['file']].get(definitions[0]['id'], {}) if len(definitions) == 1 else {}
            # Only the declaration's own input list establishes parameter origin.
            # Return variables and nested function-type parameters do not qualify.
            if _node_kind(raw) in {'FunctionDefinition', 'ModifierDefinition'}:
                lists = [n for n in raw.get('children', []) if _node_kind(n) == 'ParameterList']
                inputs = raw.get('parameters', lists[0] if lists else {})
                for parameter in inputs.get('parameters', inputs.get('children', [])):
                    if _node_kind(parameter) == 'VariableDeclaration' and type(parameter.get('id')) is int:
                        self.input_parameters[code_id].add(self.ast_key(code['file'], parameter['id']))
            if _node_kind(raw) == 'FunctionDefinition':
                attrs = _attrs(raw)
                # Exact, snapshot-validated compiler binding resolves legacy
                # implicit visibility and ignores visibility inside parameter types.
                if attrs.get('visibility') in {'external', 'public', 'internal', 'private'}:
                    visibility = attrs['visibility']
                # Both modern and pre-0.5 constructor syntax use
                # FunctionDefinition. Preserve its compiler-resolved subtype.
                if attrs.get('isConstructor') is True:
                    kind = 'constructor'
                elif attrs.get('kind') in {'function', 'constructor', 'fallback', 'receive'}:
                    kind = attrs['kind']
                elif attrs.get('name') == '':
                    kind = 'fallback'
            reference_shape = {}
            if code_id in reference_codes:
                from contract_evidence.compiler.compiler_local_references import reference_binding_body
                reference_shape = reference_binding_body(raw, self.raw_nodes[code['file']],
                    self.ast_ranges[code['file']], self.masked[code['file']])
            self.add('F', code_id, dict(kind='function', file_id=self.ident('P', code['file']),
                function_kind=_choice(kind, {'function', 'modifier', 'constructor', 'fallback', 'receive'}),
                visibility=visibility, **_function_structure(raw), **reference_shape,
                **self.current_call_value_shape(code['file'], raw)), [code_id])
        for (path, anchor_id), anchor in self.operations.items():
            code = self.code_for_declaration[(path, anchor['declaration_id'])]
            fact = dict(kind='operation',
                operation=_choice(anchor['kind'], _OPERATION_KINDS), function_id=self.function(code),
                order=self.order(code, anchor['start']),
                block_ids=self.block_ids(path, anchor['start'], anchor['end']),
                indexing_mode=_choice(anchor['indexing_mode'], {'ast', 'lexical_fallback'}),
                expression=self.expression(path, anchor['start'], anchor['end'], code))
            # The source index emits a write anchor for compiler Assignment
            # nodes and may recover their arithmetic aspect lexically. Preserve
            # compiler authority only for the exact same compound assignment;
            # an AST child inside a larger lexical fragment is not sufficient.
            if (fact['operation']=='arithmetic' and fact['indexing_mode']=='lexical_fallback'
                    and fact['expression'].get('kind')=='assignment'
                    and fact['expression'].get('operator') in ('+=','-=','*=','/=','%=')):
                matches=[n for n in self.ast_ranges[path].values() if n['kind']=='Assignment'
                    and (n['start'],n['end'])==(anchor['start'],anchor['end'])
                    and n['id'] in self.raw_nodes[path]]
                if (len(matches)==1
                        and _attrs(self.raw_nodes[path][matches[0]['id']]).get('operator')==fact['expression']['operator']
                        and fact['expression']==self.ast_expression(
                        path,self.raw_nodes[path][matches[0]['id']],code)):
                    fact['indexing_mode']='ast'
            if anchor['kind'] == 'external_call':
                fact['result_binding'] = self.result_binding(path, anchor, code)
            fact['control_path'] = self.control_path(code, anchor['start'], anchor['end'])
            if fact['operation']=='write' and fact['indexing_mode']=='ast':
                from contract_evidence.compiler.evidence_storage import state_roots
                expr=fact['expression']
                lhs=(expr.get('operands') or [{}])[0] if expr.get('kind')=='assignment' else expr.get('operand')
                if state_roots(lhs):fact['operation']='state_write'
            self.add('O', (path, anchor_id), fact, [code])

    def build_guards(self):
        for guard in self.selected['guards']:
            code = guard['code_id']
            ref = guard['source_refs'][0]
            fact = dict(kind='guard', guard_kind=_choice(guard['kind'], _GUARD_KINDS),
                        function_id=self.function(code), order=self.order(code, ref['start']),
                        applicability='not_proven',
                        control_path=self.control_path(code, ref['start'], ref['end']))
            if guard['kind'] in {'return', 'break', 'continue', 'throw', 'revert'}:
                fact.pop('guard_kind')
                fact.update(kind='control_transfer', effect={
                    'return': 'function_return', 'break': 'loop_break',
                    'continue': 'loop_continue', 'throw': 'transaction_revert', 'revert': 'transaction_revert'}[guard['kind']],
                    block_ids=self.block_ids(ref['file'], ref['start'], ref['end']))
                if guard['kind']=='return' and not re.fullmatch(r'return\s*;',self.masked[ref['file']][ref['start']:ref['end']].strip()):
                    fact['expression']=self.expression(ref['file'],ref['start'],ref['end'],code)
            elif guard['kind'] == 'modifier_application':
                fact.update(application_order=guard['application_order'],
                            resolution=_choice(guard['resolution'], _RESOLUTIONS), alternatives=[],
                            binding_basis=guard.get('binding_basis', 'unknown'),
                            arguments=[self.expression(a['file'], a['start'], a['end'], code)
                                       for a in guard.get('arguments', [])])
                for alternative in guard['alternatives']:
                    target = alternative['code_id']
                    parameters = []
                    for parameter in alternative.get('parameters', []):
                        raw = self.raw_nodes[parameter['file']].get(parameter.get('ast_id'))
                        if raw is not None:
                            symbol = self.ast_expression(parameter['file'], raw, target)
                        elif parameter.get('name'):
                            # The last token is the formal name; use its own
                            # declaration scope, never the caller's scope.
                            offset = parameter['end'] - len(parameter['name'])
                            symbol = self.lexical_symbol(parameter['file'], offset, target, parameter['name'])
                        else:
                            symbol = dict(kind='unknown_expression')
                        parameters.append(symbol)
                    bound = (len(parameters) == len(fact['arguments']) and
                             all(p['kind'] == 'symbol' for p in parameters) and
                             all(a['kind'] not in {'unknown_expression', 'lexical_features'} for a in fact['arguments']))
                    fact['alternatives'].append(dict(target_function_id=self.function(target),
                        binding_status='bound_syntax' if bound else 'unknown',
                        argument_bindings=[dict(parameter=p, argument=a) for p, a in zip(parameters, fact['arguments'])]
                        if len(parameters) == len(fact['arguments']) else [],
                        placeholder_count=len(alternative['placeholder_offsets']),
                        placeholders=[dict(order=self.order(target, offset),
                                           control_path=self.control_path(target, offset, offset + 1))
                                      for offset in alternative['placeholder_offsets']],
                        segments=[dict(phase=s['phase'],
                                       start_order=self.order(target, s['source_ref']['start']),
                                       end_order=self.order(target, s['source_ref']['end']))
                                  for s in alternative['segments']]))
                if guard.get('continuation_guard_id'):
                    fact['continuation_guard_id'] = self.ident('G', guard['continuation_guard_id'])
                if guard.get('continuation_code_id'):
                    fact['continuation_function_id'] = self.function(guard['continuation_code_id'])
            else:
                condition = self.expression(ref['file'], ref['start'], ref['end'], code, condition=True)
                unique = {}
                for relation in guard.get('candidate_relations', []):
                    operation = (ref['file'], relation['anchor_id'])
                    if operation not in self.operations:
                        continue
                    # Different declarations are connected through typed call/modifier facts.
                    if relation['source_order'] == 'different_declaration':
                        continue
                    op = self.operation_id(*operation)
                    unique[op] = dict(operation_id=op, source_order=relation['source_order'],
                                      scope_relation=relation['scope_relation'],
                                      **self.result_symbol_relation(operation, guard, condition))
                fact.update(condition=condition,
                            operation_relations=list(unique.values()),
                            block_ids=self.block_ids(ref['file'], ref['start'], ref['end']),
                            control_ids=[self.ident('B', key) for key in guard['scope']['control_path']])
                if guard['kind'] in ('require','assert'):
                    rollback=self.rollback_origin(ref['file'],ref['start'],ref['end'],guard['kind'],code)
                    if rollback:fact['rollback_check']=rollback
                span=self.condition_span(ref['file'],ref['start'],ref['end'],code)
                dependencies=[self.ident('D',r['id']) for r in self.selected['state_relations']
                    if span is not None and r['kind']=='call_dependency' and r['source_code_id']==code
                    and any(s['file']==ref['file'] and span[0]<=s['start'] and s['end']<=span[1]
                            for s in r['source_refs'])]
                if dependencies:fact['condition_dependency_ids']=dependencies
            self.add('G', guard['id'], fact, [guard['id'], code])

    def rollback_builtin(self,path,callee,target=None):
        """Recognize legacy compiler-owned IDs outside a complete source AST.

        Solc 0.4.24/0.4.26 assign source declarations within the SourceUnit ID
        range and allocate implicit builtin declarations after those units. A
        missing user definition retains an ID inside its original unit range;
        it cannot gain authority from an absent target and a matching signature.
        """
        if _compiler_rollback_builtin(callee,target):return True
        if target or _node_kind(callee)!='Identifier':return False
        attrs=_attrs(callee);reference=attrs.get('referencedDeclaration')
        name=attrs.get('name',attrs.get('value'))
        signatures={'function (bool) pure'}
        if name=='require':signatures.add('function (bool,string memory) pure')
        if (name not in ('require','assert')
                or attrs.get('type') not in signatures
                or type(reference) is not int or reference<0):return False
        roots=[]
        for unit_path,unit in self.ast_units.items():
            if unit!=self.ast_units[path]:continue
            index=self.aligned['files'][unit_path]['index'];wrapper=index.get('compiler_ast') or {}
            if wrapper.get('provenance',{}).get('compiler',{}).get('version') not in ('0.4.24','0.4.26'):return False
            # Imported declaration IDs may exceed the main file's root even
            # when their source AST was omitted. The bounded legacy fallback
            # deliberately excludes imports, including omitted import nodes.
            if (re.search(r'\bimport\b',self.masked[unit_path])
                    or any(_node_kind(n)=='ImportDirective' for n in self.raw_nodes[unit_path].values())):return False
            root=wrapper.get('ast',wrapper.get('AST',wrapper));root_id=root.get('id')
            if (_node_kind(root)!='SourceUnit' or type(root_id) is not int or root_id<0
                    or root_id not in self.ast_ranges[unit_path]
                    or any(type(key) is not int or not 0<=key<=root_id for key in self.raw_nodes[unit_path])):return False
            root_range=self.ast_ranges[unit_path][root_id]
            if (self.masked[unit_path][:root_range['start']].strip()
                    or self.masked[unit_path][root_range['end']:].strip()):return False
            for declaration in index['declarations']:
                if declaration.get('indexing_mode')=='ast':
                    if declaration.get('ast_id') not in self.raw_nodes[unit_path]:return False
                elif re.match(r'(?:function|constructor|fallback|receive|modifier)\b',
                        self.masked[unit_path][declaration['start']:declaration['end']]):return False
            roots.append(root_id)
        return bool(roots) and reference>max(roots)

    def rollback_origin(self,path,start,end,name,code):
        """Certify the actual compiler callee, including one pure legacy helper.

        Legacy internal calls dispatch virtually. A helper certificate therefore
        requires a complete compilation-unit contract inventory and rejects any
        possible same-name override; the source name alone grants no authority.
        """
        calls=[self.raw_nodes[path][n['id']] for n in self.ast_ranges[path].values()
            if n['kind']=='FunctionCall' and n['start']==start and n['end']<=end]
        if len(calls)!=1:return None
        call=calls[0];children=call.get('children',[])
        callee=call.get('expression',children[0] if children else {})
        args=call.get('arguments',children[1:]);attrs=_attrs(callee)
        if (_node_kind(callee)!='Identifier' or attrs.get('name',attrs.get('value'))!=name
                or not args):return None
        target=self.unit_nodes.get(self.ast_key(path,attrs.get('referencedDeclaration')),
            self.raw_nodes[path].get(attrs.get('referencedDeclaration')))
        if target is None:return 'compiler_builtin' if self.rollback_builtin(path,callee) else None
        if _node_kind(target)!='FunctionDefinition' or len(args)!=1:return None
        target_attrs=_attrs(target)
        if target_attrs.get('visibility') not in ('internal','private'):return None
        lists=[n for n in target.get('children',[]) if _node_kind(n)=='ParameterList']
        inputs=target.get('parameters',lists[0] if lists else {})
        parameters=inputs.get('parameters',inputs.get('children',[]))
        if (len(parameters)!=1 or _node_kind(parameters[0])!='VariableDeclaration'
                or _type_fields(_attrs(parameters[0])).get('type_family')!='boolean'):return None
        blocks=[n for n in target.get('children',[]) if _node_kind(n)=='Block']
        body=target.get('body',blocks[0] if len(blocks)==1 else {})
        if not isinstance(body,dict) or _node_kind(body)!='Block':return None
        modifiers=target.get('modifiers',[n for n in target.get('children',[]) if _node_kind(n)=='ModifierInvocation'])
        if modifiers:return None
        statements=body.get('statements',body.get('children',[]))
        if len(statements)!=1 or _node_kind(statements[0])!='IfStatement':return None
        branch=statements[0];parts=branch.get('children',[])
        condition=branch.get('condition',parts[0] if parts else {})
        yes=branch.get('trueBody',parts[1] if len(parts)>1 else {})
        no=branch.get('falseBody',parts[2] if len(parts)>2 else None)
        if no is not None or _node_kind(condition)!='UnaryOperation' or _attrs(condition).get('operator')!='!':return None
        operand=condition.get('subExpression',(condition.get('children') or [{}])[0])
        if (_node_kind(operand)!='Identifier'
                or _attrs(operand).get('referencedDeclaration')!=parameters[0].get('id')):return None
        leaves=yes.get('statements',yes.get('children',[])) if _node_kind(yes)=='Block' else [yes]
        if len(leaves)!=1 or _node_kind(leaves[0])!='Throw':return None
        # All possible runtime descendants in this compilation must resolve the
        # same helper. Incomplete or foreign inheritance remains unknown.
        nodes={key[2]:node for key,node in self.unit_nodes.items() if key[1]==self.ast_units[path]}
        for unit_path,unit in self.ast_units.items():
            if unit!=self.ast_units[path]:continue
            index=self.aligned['files'][unit_path]['index']
            wrapper=index.get('compiler_ast') or {}
            root=wrapper.get('ast',wrapper.get('AST',wrapper))
            if _node_kind(root)!='SourceUnit':return None
            # Lexical declarations are only a veto here: missing compiler
            # coverage can hide an override and cannot establish safe dispatch.
            for declaration in index['declarations']:
                if declaration.get('indexing_mode')=='ast':
                    if declaration.get('ast_id') not in nodes:return None
                elif re.match(r'(?:function|constructor|fallback|receive|modifier)\b',
                        self.masked[unit_path][declaration['start']:declaration['end']]):return None
        contracts={key:node for key,node in nodes.items() if _node_kind(node)=='ContractDefinition'}
        owners={child.get('id'):contract_id for contract_id,contract in contracts.items()
            for child in contract.get('nodes',contract.get('children',[]))
            if _node_kind(child) in ('FunctionDefinition','ModifierDefinition')}
        owner=owners.get(target.get('id'))
        declarations=[n for n in self.ast_ranges[path].values()
            if n['kind']=='FunctionDefinition' and (n['start'],n['end'])==(self.code[code]['start'],self.code[code]['end'])]
        caller=owners.get(declarations[0]['id']) if len(declarations)==1 else None
        if owner is None or caller is None:return None
        for contract_id,contract in contracts.items():
            bases=_attrs(contract).get('linearizedBaseContracts')
            if (not isinstance(bases,list) or not bases or bases[0]!=contract_id
                    or any(type(base) is not int or base not in contracts for base in bases)):return None
        if owner not in _attrs(contracts[caller])['linearizedBaseContracts']:return None
        if target_attrs.get('visibility')!='private':
            descendants=[contract_id for contract_id,contract in contracts.items()
                if caller in _attrs(contract)['linearizedBaseContracts']]
            possible=set().union(*(set(_attrs(contracts[c])['linearizedBaseContracts']) for c in descendants))
            if any(_node_kind(node)=='FunctionDefinition' and node.get('id')!=target.get('id')
                    and _attrs(node).get('name')==target_attrs.get('name')
                    and owners.get(node.get('id')) in possible for node in nodes.values()):return None
        elif owner!=caller:return None
        return 'compiler_local_boolean_revert'

    def build_relations(self):
        for relation in self.selected['state_relations']:
            if relation['kind'] == 'call_dependency':
                code, ref = relation['source_code_id'], relation['source_refs'][0]
                fact = dict(kind='call_relation', function_id=self.function(code),
                    order=self.order(code, ref['start']),
                    target_function_ids=[self.function(target) for target in relation['target_code_ids']],
                    resolution=_choice(relation['resolution'], _RESOLUTIONS))
                fact.update(control_path=self.control_path(code, ref['start'], ref['end']),
                            binding_basis=relation.get('binding_basis', 'unknown'), alternatives=[])
                for alternative in relation.get('argument_alternatives', []):
                    target = alternative['code_id']
                    parameters = [self.parameter_expression(p, target) for p in alternative['parameters']]
                    arguments = [self.expression(a['file'], a['start'], a['end'], code) if a else
                                 dict(kind='unknown_expression') for a in alternative['arguments']]
                    bound = (len(parameters) == len(arguments) and all(p['kind'] == 'symbol' for p in parameters)
                             and all(a['kind'] not in {'unknown_expression', 'lexical_features'} for a in arguments))
                    entry = dict(target_function_id=self.function(target),
                        binding_status='bound_syntax' if bound else 'unknown',
                        argument_bindings=[dict(parameter=p, argument=a) for p, a in zip(parameters, arguments)]
                        if len(parameters) == len(arguments) else [])
                    summary = next((s for s in self.selected['summaries'] if s['code_id'] == target), None)
                    if summary:
                        entry['summary_id'] = self.ident('S', summary['id'])
                    fact['alternatives'].append(entry)
                if 'external_boundary' in relation:
                    boundary = relation['external_boundary']
                    fact['external_boundary'] = {key: boundary[key] for key in
                        ('operation', 'receiver_basis', 'outcome', 'failure_reporting', 'execution_context')}
            else:
                fact = dict(kind='state_relation', state_id=self.ident('V', ('state', relation['state']['id'])),
                            resolution='conservative_lexical', status='possible_dependency')
                for group in ('readers', 'writers'):
                    fact[group] = []
                    for use in relation[group]:
                        code = use['code_id']
                        if code not in self.selected_code:
                            continue
                        fact[group].append(dict(function_id=self.function(code),
                            orders=sorted({self.order(code, ref['start']) for ref in use['source_refs']}),
                            accesses=[dict(order=self.order(code, ref['start']),
                                binding_basis=ref.get('binding_basis', 'unknown'),
                                access_basis=ref.get('access_basis', 'unknown'),
                                control_path=self.control_path(code, ref['start'], ref['end']))
                                for ref in use['source_refs']]))
            self.add('D', relation['id'], fact, [relation['id']])

    def build_state_lifecycles(self):
        """Compiler observations scoped to a declaration; incomplete effects veto invariants.

        This is a full declaring-contract inventory independent of the selected
        function context. Its ordinals are source order, not execution order.
        A certificate is deliberately limited to one non-inherited contract,
        literal scalar initialization and unconditional literal constructor writes.
        """
        total_contracts=sum(n['kind']=='ContractDefinition' for ranges in self.ast_ranges.values() for n in ranges.values())
        for relation in self.selected['state_relations']:
            if relation['kind']!='state_dependency':continue
            fact=self.facts[self.ident('D',relation['id'])];symbol=fact['state_id']
            ref=relation['state']['source_ref'];path=ref['file'];ranges=self.ast_ranges[path]
            matches=[n for n in ranges.values() if n['kind']=='VariableDeclaration'
                     and n.get('state_variable') is True and ref['start']<=n['start']<ref['end']
                     and self.ast_state_symbols.get(self.ast_key(path,n['id']))==symbol]
            if len(matches)!=1:continue
            declaration=matches[0];raw=self.raw_nodes[path][declaration['id']]
            owners=[n for n in ranges.values() if n['kind']=='ContractDefinition'
                    and n['start']<=declaration['start'] and declaration['end']<=n['end']]
            if len(owners)!=1:continue
            owner=owners[0];contract=self.raw_nodes[path][owner['id']]
            nodes=list(_ast_walk(contract));effects=set();writes=[]
            if len(nodes)>10000:effects.add('inventory_limit')
            effect_coverage_complete = not any(a['indexing_mode']!='ast' and a['kind'] in ('write','state_write','call','external_call')
                   and owner['start']<=a['start']<owner['end']
                   for a in self.aligned['files'][path]['index']['anchors'])
            if not effect_coverage_complete:
                effects.add('incomplete_ast')
            # Use no function scope for lifecycle expressions. All identifiers
            # retain their compiler declaration identity, never a local alias.
            def project(node):
                prior=set(self.expression_gaps)
                try:return self.ast_expression(path,node,None)
                finally:self.expression_gaps=prior
            children=raw.get('children',[])
            init=raw.get('value') if 'nodeType' in raw else next((n for n in children
                if _node_kind(n) not in ('ElementaryTypeName','ArrayTypeName','Mapping','UserDefinedTypeName','FunctionTypeName')),None)
            declaration_text=self.masked[path][declaration['start']:declaration['end']]
            if ('nodeType' in raw and 'value' not in raw
                    or init is None and re.search(r'(?<![=!<>])=(?!=)',declaration_text)):
                effects.add('incomplete_ast')
            typ=dict(_type_fields(_attrs(raw)),type_basis='compiler_ast')
            default=(dict(kind='literal',literal_kind='boolean',value=False) if typ.get('type_family')=='boolean' else
                     dict(kind='literal',literal_kind='integer',value=0) if typ.get('type_family') in ('unsigned_integer','signed_integer') else
                     dict(kind='unknown_expression'))
            initialization=dict(kind='explicit_initializer' if init is not None else 'declaration_default',
                                expression=project(init) if init is not None else default)
            members=contract.get('nodes',contract.get('children',[]))
            constructors=[]
            for member in members:
                attrs=_attrs(member)
                if _node_kind(member)=='InheritanceSpecifier':effects.add('inheritance')
                if _node_kind(member)=='ModifierDefinition':effects.add('unsupported_construction')
                if _node_kind(member)!='FunctionDefinition':continue
                if attrs.get('isConstructor') is True or attrs.get('kind')=='constructor':constructors.append(member)
            if contract.get('baseContracts') or len(_attrs(contract).get('linearizedBaseContracts',[]))>1:
                effects.add('inheritance')
            for constructor in constructors:
                parts=constructor.get('children',[])
                body=constructor.get('body',next((n for n in parts if _node_kind(n)=='Block'),{})) or {}
                statements=body.get('statements',body.get('children',[]))
                params=constructor.get('parameters',next((n for n in parts if _node_kind(n)=='ParameterList'),{}))
                if (params.get('parameters',params.get('children',[])) or constructor.get('modifiers')
                        or any(_node_kind(n)=='ModifierInvocation' for n in parts)):
                    effects.add('unsupported_construction')
                for statement in statements:
                    expr=statement.get('expression',next(iter(statement.get('children',[])),{}))
                    ec=expr.get('children',[])
                    lhs=expr.get('leftHandSide',ec[0] if ec else {})
                    rhs=expr.get('rightHandSide',ec[1] if len(ec)>1 else {})
                    if (_node_kind(statement)!='ExpressionStatement' or _node_kind(expr)!='Assignment'
                            or _attrs(expr).get('operator')!='=' or _node_kind(lhs)!='Identifier'
                            or _node_kind(rhs)!='Literal'):
                        effects.add('unsupported_construction')
            if len(constructors)>1:effects.add('unsupported_construction')
            for node,_ in nodes[:10000]:
                kind=_node_kind(node);attrs=_attrs(node);node_range=ranges.get(node.get('id'))
                empty_parameters=(kind=='ParameterList' and not node.get('parameters',node.get('children',[])))
                if node_range is None and not empty_parameters:effects.add('incomplete_ast')
                if kind=='InlineAssembly':effects.add('inline_assembly')
                if kind=='VariableDeclaration' and attrs.get('stateVariable'):
                    # An omitted initializer on a *different* state can hide a
                    # write/call affecting this scalar during construction.
                    children=node.get('children',[])
                    value=node.get('value') if 'nodeType' in node else next((n for n in children
                        if _node_kind(n) not in ('ElementaryTypeName','ArrayTypeName','Mapping','UserDefinedTypeName','FunctionTypeName')),None)
                    source=self.masked[path][node_range['start']:node_range['end']] if node_range else ''
                    if ('nodeType' in node and 'value' not in node
                            or value is None and re.search(r'(?<![=!<>])=(?!=)',source)):
                        effects.add('incomplete_ast')
                if kind=='Identifier':
                    referenced=attrs.get('referencedDeclaration')
                    target=self.unit_nodes.get(self.ast_key(path,referenced),{})
                    spelling=attrs.get('name',attrs.get('value'))
                    if (type(referenced) is int and referenced>=0 and
                            (not target or _attrs(target).get('name')!=spelling)
                            and not (not target and spelling in ('require','assert'))):
                        effects.add('incomplete_ast')
                if kind=='VariableDeclaration' and not attrs.get('stateVariable') and (
                        attrs.get('storageLocation')=='storage' or ' storage' in str(attrs.get('type',attrs.get('typeDescriptions',{})))):
                    effects.add('storage_alias')
                if kind=='FunctionCall':
                    callee=node.get('expression',next(iter(node.get('children',[])),{}));ca=_attrs(callee)
                    if not (_node_kind(callee)=='Identifier' and ca.get('name',ca.get('value')) in ('require','assert')
                            and ca.get('referencedDeclaration') not in self.raw_nodes[path]):effects.add('opaque_call')
                if kind not in ('Assignment','UnaryOperation'):continue
                if kind=='UnaryOperation' and attrs.get('operator') not in ('++','--','delete'):continue
                expression=project(node)
                if expression.get('kind')=='unknown_expression':effects.add('unsupported_write')
                target=node.get('leftHandSide',node.get('subExpression',next(iter(node.get('children',[])),{})))
                if _node_kind(target) not in ('Identifier','IndexAccess'):effects.add('unsupported_write')
                base=target
                while _node_kind(base)=='IndexAccess':
                    base=base.get('baseExpression',next(iter(base.get('children',[])),{}))
                target_ref=_attrs(base).get('referencedDeclaration')
                resolved=self.unit_nodes.get(self.ast_key(path,target_ref),{})
                if (_node_kind(base)!='Identifier' or type(target_ref) is not int or target_ref<0
                        or _node_kind(resolved)!='VariableDeclaration'
                        or _attrs(resolved).get('name')!=_attrs(base).get('name',_attrs(base).get('value'))):
                    effects.add('unsupported_write')
                if symbol not in self.written_symbols(expression):continue
                containing=[m for m in members if _node_kind(m) in ('FunctionDefinition','ModifierDefinition')
                    and (mr:=ranges.get(m.get('id'))) and node_range
                    and mr['start']<=node_range['start'] and node_range['end']<=mr['end']]
                if len(containing)!=1:effects.add('incomplete_ast');continue
                enclosing=containing[0];phase='construction' if enclosing in constructors else 'runtime'
                writes.append(dict(phase=phase,declaration_id=self.ident('X',self.ast_key(path,enclosing['id'])),
                    order=node_range['start'],expression=expression))
            if len(writes)>64:effects.add('inventory_limit')
            life=dict(binding_basis='compiler_ast',declaration_id=self.ident('X',self.ast_key(path,declaration['id'])),
                      contract_id=self.ident('X',self.ast_key(path,owner['id'])),initialization=initialization,
                      writes=sorted(writes,key=lambda w:w['order'])[:64],unknown_effects=sorted(effects),
                      scope_kind='single_contract' if total_contracts==1 and not self.raw_record.get('dependencies') else 'declaring_contract')
            # Ordinal positions do not disclose source offsets or claim runtime order.
            for i,write in enumerate(life['writes']):write['order']=i
            value=invariant_state_value(life,symbol,typ)
            life.update(value_status='invariant' if value is not None else 'unknown',value=value)
            fact['state_lifecycle']=life
            from contract_evidence.compiler.compiler_array_integrity import append_only_length
            descendant = any(n['kind'] == 'ContractDefinition' and n['id'] != owner['id']
                and owner['id'] in _attrs(self.raw_nodes[path][n['id']]).get('linearizedBaseContracts', [])
                for n in ranges.values())
            # The source-effect inventory catches omitted AST bodies. Lexical
            # inheritance/assembly also veto absent or partially supplied ASTs.
            inheritance_or_assembly = re.search(r'\bassembly\b|\bcontract\s+\w+\s+is\b', self.masked[path])
            if (effect_coverage_complete and not descendant and not inheritance_or_assembly
                    and not self.raw_record.get('dependencies')
                    and append_only_length(contract, raw, symbol, project)):
                fact['array_length_policy'] = 'native_append_only'

    def build_local_reference_metadata(self, packet):
        """Enrich retained local uses without changing operations or alias paths.

        A resolved initialized storage alias already projects its state path.
        Keep that representation unchanged; metadata supplies declaration facts
        only for references still appearing as their own compiler symbol.
        """
        from contract_evidence.compiler.compiler_local_references import local_reference_metadata
        referenced = set()
        def collect(value):
            if isinstance(value, dict):
                if value.get('kind') == 'symbol' and value.get('role') == 'referenced_symbol':
                    referenced.add(value['id'])
                for child in value.values():
                    collect(child)
            elif isinstance(value, list):
                for child in value:
                    collect(child)
        collect(packet['evidence'])
        symbols = {tuple(original): key for key, original in self.audit_maps['V'].items()
                   if key in referenced and isinstance(original, (tuple, list))
                   and len(original) == 3 and original[0] == 'ast'}
        rows = {row['id']: row for row in packet['symbol_types']}
        for path, nodes in self.raw_nodes.items():
            uses = defaultdict(list)
            for node in nodes.values():
                if _node_kind(node) == 'Identifier' and node.get('id') in self.ast_ranges[path]:
                    uses[_attrs(node).get('referencedDeclaration')].append(node)
            for statement in nodes.values():
                if _node_kind(statement) != 'VariableDeclarationStatement':
                    continue
                declarations = statement.get('declarations', [n for n in statement.get('children', [])
                    if _node_kind(n) == 'VariableDeclaration'])
                # Tuple omissions and partial declarations do not establish a
                # single reference initializer. Retain their original facts.
                if len(declarations) != 1 or not isinstance(declarations[0], dict):
                    continue
                declaration = declarations[0]
                symbol = symbols.get(self.ast_key(path, declaration.get('id')))
                row = rows.get(symbol)
                position = self.ast_ranges[path].get(statement.get('id'))
                declared = self.ast_ranges[path].get(declaration.get('id'))
                if (row is None or row.get('type_basis') != 'compiler_ast'
                        or position is None or declared is None
                        or not position['start'] <= declared['start'] < declared['end'] <= position['end']):
                    continue
                metadata = local_reference_metadata(declaration, statement,
                    uses.get(declaration.get('id'), []),
                    self.masked[path][position['start']:position['end']])
                if metadata and row.get('type_family') in ('unknown', metadata['type_family']):
                    row.update(metadata)

    def parameter_expression(self, parameter, code):
        raw = self.raw_nodes[parameter['file']].get(parameter.get('ast_id'))
        if raw is not None:
            return self.ast_expression(parameter['file'], raw, code)
        if parameter.get('name'):
            return self.lexical_symbol(parameter['file'], parameter['end'] - len(parameter['name']), code, parameter['name'])
        return dict(kind='unknown_expression')

    def build_summaries_and_gaps(self):
        for summary in self.selected['summaries']:
            code = summary['code_id']
            effects = []
            for effect in summary['conditional_effects']:
                ref = effect['source_refs'][0]
                effects.append(dict(effect=_choice(effect['kind'], _OPERATION_KINDS | {'return'}),
                    order=self.order(code, ref['start']), condition_status='reachable_execution_required',
                    control_path=self.control_path(code, ref['start'], ref['end']),
                    expression=self.expression(ref['file'], ref['start'], ref['end'], code)))
            self.add('S', summary['id'], dict(kind='library_summary', function_id=self.function(code),
                precondition_kinds=sorted({_choice(p['kind'], {'documented_assumption', 'unspecified_caller_assumptions'})
                                           for p in summary['preconditions']}),
                preconditions=[dict(kind=_choice(p['kind'], {'documented_assumption', 'unspecified_caller_assumptions'}),
                                    status='assumption_not_verified', expression=dict(kind='unknown_expression'))
                               for p in summary['preconditions']],
                check_ids=[self.ident('G', check['guard_id']) for check in summary['checks']],
                conditional_effects=effects, status='conditional_not_verified'), [summary['id'], code])
        gaps = {}
        for gap in self.selected['missing']:
            kind = _choice(gap['kind'], _GAPS, 'other_analysis_gap')
            related = []
            for old, prefix in (('guard_id', 'G'), ('state_relation_id', 'D'), ('summary_id', 'S')):
                if gap.get(old):
                    related.append(self.ident(prefix, gap[old]))
            for ref in gap.get('source_refs', []):
                if ref.get('code_id') in self.selected_code:
                    related.append(self.function(ref['code_id']))
            key = (kind, tuple(sorted(set(related))))
            item = gaps.setdefault(key, dict(kind='missing_fact', missing_kind=kind,
                                             candidate_ids=[], related_ids=list(key[1])))
            candidate = self.ident('C', gap['candidate_id'])
            if candidate not in item['candidate_ids']:
                item['candidate_ids'].append(candidate)
        for key, fact in gaps.items():
            self.add('M', key, fact)
        for code in sorted(self.expression_gaps, key=self.function):
            candidate_ids = [self.ident('C', c['id']) for c in self.candidates
                             if code in self.choices[c['id']]['code_ids']]
            self.add('M', ('expression_structure_unknown', code), dict(kind='missing_fact',
                missing_kind='expression_structure_unknown', candidate_ids=candidate_ids,
                related_ids=[self.function(code)]))

    def build(self):
        for candidate in self.candidates:
            self.ident('C', candidate['id'])
        selected_reports = {r for c in self.candidates for r in c['record_ids']}
        risks = {r['id']: r for r in self.aligned['risk_evidence']}
        raw_reports = {r['id']: r for r in self.raw_record.get('evidence', [])}
        runs = []
        for run in self.aligned['tool_runs']:
            reports = [r for r in risks.values() if r['tool_run_id'] == run['id']]
            runs.append(dict(id=self.ident('T', run['id']),
                tool=_choice(run['tool'], {'slither', 'mythril', 'smartcheck', 'source_patterns'}, 'other'), status=run['status'],
                supports=None if run['supports'] is None else [c for c in run['supports'] if c in self.labels],
                scope=('unknown' if run['scope'] is None or 'files' not in run['scope'] else
                       'covered' if set(run['scope']['files']) & set(self.aligned['files']) else 'outside'),
                target_report_count=sum(r['id'] in selected_reports for r in reports),
                unmapped_report_count=sum(r['id'] not in selected_reports for r in reports)))
            if 'capabilities' in run:
                runs[-1]['supports'] = None  # partial profiles have no implicit negative complement
                runs[-1]['capabilities'] = [dict(category=c, support=state)
                    for c, state in sorted(run['capabilities'].items()) if c in self.labels]
        self.build_functions_and_operations()
        self.build_guards()
        self.build_relations()
        from contract_evidence.compiler.evidence_storage import link_writes
        link_writes(list(self.facts.values()))
        self.build_summaries_and_gaps()
        for report_id in risks:
            if report_id not in selected_reports:
                continue
            self.ident('R', report_id)
        candidates = []
        for candidate in self.candidates:
            cid = self.ident('C', candidate['id'])
            choice = self.choices[candidate['id']]
            evidence_ids = {self.function(code) for code in choice['code_ids']}
            evidence_ids.update(self.operation_id(*key) for key in choice['operation_keys'])
            for field, prefix in (('guard_ids', 'G'), ('summary_ids', 'S'), ('state_relation_ids', 'D')):
                evidence_ids.update(self.ident(prefix, original) for original in choice[field])
            evidence_ids.update(key for key, fact in self.facts.items()
                                if fact['kind'] == 'missing_fact' and cid in fact['candidate_ids'])
            for report_id in candidate['record_ids']:
                risk = risks[report_id]
                parents = raw_reports[report_id].get('parents', []) + raw_reports[report_id].get('reused_from', [])
                parent_ids = [self.ident('R', p) for p in parents if p in selected_reports]
                rid = self.add('R', report_id, dict(kind='report', run_id=self.ident('T', risk['tool_run_id']),
                    category=candidate['category'], polarity=risk['polarity'], alignment=risk['location_status'],
                    operation_ids=[self.operation_id(candidate['file'], a) for a in risk['anchor_ids']
                                   if (candidate['file'], a) in self.operations], parent_report_ids=parent_ids,
                    provenance_status='no_parent_refs' if not parents else
                                      'verified_parent_refs' if len(parent_ids) == len(parents) else 'partial_parent_refs'))
                report=self.facts[rid]
                if (candidate['category']=='SWC-104' or candidate['category']=='SWC-101' and any(
                        self.facts[oid].get('indexing_mode')=='ast' for oid in report['operation_ids'])):
                    from contract_evidence.collection.hypotheses import _direct_grounding, _direct_report_operations
                    raw=raw_reports[report_id];file=self.aligned['files'][candidate['file']]
                    anchors=[a for a in file['index']['anchors'] if a['id'] in risk['anchor_ids']
                             and (candidate['file'],a['id']) in self.operations]
                    direct=(_direct_report_operations(raw,anchors,file['index']) if candidate['category']=='SWC-101'
                            else [a['id'] for a in anchors if _direct_grounding(raw,a,file['index'])])
                    if (not direct and candidate['category'] == 'SWC-104'
                            and self.aligned.get('semantic_alignment', {}).get('report_locations', {}).get(report_id, {}).get('status') == 'mapped'):
                        direct = _direct_report_operations(raw, anchors, file['index'])
                    report['direct_operation_ids']=([self.operation_id(candidate['file'],aid) for aid in direct]
                        if not raw.get('trigger') and not raw.get('state_variables') else [])
                evidence_ids.add(rid)
            observations = []
            for observation in self.aligned['tool_matrix'][candidate['id']]:
                observations.append(dict(run_id=self.ident('T', observation['run_id']),
                    **{key: observation[key] for key in ('status', 'support', 'scope', 'observation', 'polarity')},
                    report_ids=[self.ident('R', r) for r in observation['record_ids'] if r in selected_reports]))
            candidates.append(dict(id=cid, category=candidate['category'], alignment=candidate['alignment'],
                evidence_ids=sorted(evidence_ids), tool_observations=observations,
                operation_inventory=[dict(function_id=self.function(code), indexed_operation_count=self.operation_counts[code])
                                     for code in sorted(choice['code_ids'], key=self.function)]))
        self.build_state_lifecycles()
        packet = dict(schema_version=1, source_policy='strict_no_source', candidates=candidates,
            compiler=_compiler_context(self.raw_record, self.aligned),
            evidence=list(self.facts.values()), tool_runs=runs,
            coverage=dict(status='candidate_evidence_available' if candidates else 'insufficient_target_evidence',
                scope_kind='target_candidate_context', target_candidate_count=len(candidates),
                target_report_count=len(selected_reports), excluded_unmapped_reports=len(risks) - len(selected_reports),
                selected_function_count=len(self.selected_code), total_function_count=len(self.code),
                unreported_categories=sorted(set(self.labels) - {c['category'] for c in candidates}), **self.omitted),
            semantics=list(_SEMANTICS))
        packet['symbol_types'] = _shared_symbol_types(packet['evidence'])
        from .semantic_alignment_projection import project as project_alignment
        project_alignment(self, packet)
        self.build_local_reference_metadata(packet)
        # Shared type conflicts also veto certificates; lifecycle extraction
        # must not override an ambiguous type observed elsewhere in the packet.
        shared_types={s['id']:s for s in packet['symbol_types']}
        for fact in packet['evidence']:
            if life:=fact.get('state_lifecycle'):
                value=invariant_state_value(life,fact['state_id'],shared_types.get(fact['state_id'],{}))
                life.update(value_status='invariant' if value is not None else 'unknown',value=value)
        _explicit_execution_relations(packet)
        from contract_evidence.evidence.model.evidence_failure_projection import attach_failure_paths
        attach_failure_paths(self, packet)
        from contract_evidence.evidence.model.evidence_completion_projection import attach_completions
        attach_completions(self, packet)
        validate_packet(packet)
        from contract_evidence.verification.effects.evidence_authority import retain_certificates
        retain_certificates(packet)
        return dict(packet=packet, audit=dict(aligned=self.aligned, context=self.context,
                    selected_context=self.selected, id_maps=dict(self.audit_maps),
                    statistics=dict(packet_bytes=len(json.dumps(packet, separators=(',', ':')).encode()),
                                    target_candidate_count=len(candidates), evidence_fact_count=len(self.facts))))


def _solidifi_projection(record, aligned, configured):
    """Project grounded reports through a fixed codebook, without reading truth.

    Source indexes and semantic facts are reused unchanged. Native alternatives
    get distinct report/candidate identities; original records remain in audit.
    """
    def targets(category):
        return tuple(target for target in _SOLIDIFI_CATEGORIES.get(category, ())
                     if target in configured) or (category,)

    report_ids, risks, links = {}, [], []
    for risk in aligned['risk_evidence']:
        for category in targets(risk['category']):
            identifier = (risk['id'] if category == risk['category'] else
                          'solidifi:' + digest([risk['id'], category]))
            report_ids[risk['id'], category] = identifier
            risks.append(dict(risk, id=identifier, category=category))
            if category != risk['category']:
                links.append(dict(original_report_id=risk['id'], original_category=risk['category'],
                                  report_id=identifier, category=category))
    if len({risk['id'] for risk in risks}) != len(risks):
        raise ValueError('Taxonomy projection requires distinct report identities')
    original_categories = {risk['id']: risk['category'] for risk in aligned['risk_evidence']}

    def parents(identifiers, category):
        output = []
        for identifier in identifiers:
            if identifier not in original_categories:
                output.append(identifier)
                continue
            alternatives = targets(original_categories[identifier])
            selected = (category,) if category in alternatives else alternatives
            output.extend(report_ids[identifier, target] for target in selected)
        return output

    reports = []
    for original in record.get('evidence', []):
        for category in targets(original_categories[original['id']]):
            report = dict(original, id=report_ids[original['id'], category], category=category)
            for field in ('parents', 'reused_from'):
                if field in report:
                    report[field] = parents(report[field], category)
            reports.append(report)
    candidates, archived_candidates = [], []
    candidate_ids = {}
    # Audit identities cover both partitions; projecting an archived question
    # must neither erase its provenance nor put it back into model routing.
    for originals, destination in ((aligned['candidates'], candidates),
                                   (aligned.get('archived_candidates', []), archived_candidates)):
        for original in originals:
            for category in targets(original['category']):
                identifier = (original['id'] if category == original['category'] else
                              'K' + digest([original['id'], category])[:16])
                destination.append(dict(original, id=identifier, category=category,
                                        record_ids=[report_ids[key, category] for key in original['record_ids']]))
                candidate_ids[original['id'], category] = identifier
    runs = [dict(run, supports=None if run['supports'] is None else
                 sorted({target for category in run['supports'] for target in targets(category)}))
            for run in aligned['tool_runs']]
    for run in runs:
        if 'capabilities' in run:
            # A broad SWC detector does not prove the ability to discriminate
            # two native labels sharing the same underlying witness.
            states = defaultdict(set)
            for category, state in run['capabilities'].items():
                mapped = targets(category)
                ambiguous = len(_SOLIDIFI_CATEGORIES.get(category, (category,))) != 1
                for target in mapped:
                    states[target].add('unknown' if ambiguous else state)
            run['capabilities'] = {category: next(iter(values)) if len(values) == 1 else 'unknown'
                                   for category, values in states.items()}
    matrix = {candidate['id']: [_observation(run, candidate, risks) for run in runs]
              for candidate in candidates}
    alignment_audit = []
    for entry in aligned.get('alignment_audit', []):
        for category in targets(original_categories[entry['record_id']]):
            alignment_audit.append(dict(entry,
                native_candidate_id=entry['candidate_id'], native_record_id=entry['record_id'],
                candidate_id=candidate_ids[entry['candidate_id'], category],
                record_id=report_ids[entry['record_id'], category], projected_category=category))
    projected = dict(aligned, candidates=candidates, risk_evidence=risks, tool_runs=runs, tool_matrix=matrix,
                     archived_candidates=archived_candidates,
                     archived_tool_matrix={c['id']: [_observation(run, c, risks) for run in runs]
                                           for c in archived_candidates}, alignment_audit=alignment_audit)
    if 'semantic_alignment' in aligned:
        semantic = copy.deepcopy(aligned['semantic_alignment'])
        semantic['routed_candidate_ids'] = sorted({mapped for (original, category), mapped in candidate_ids.items()
                                                  if original in semantic['routed_candidate_ids']})
        for group in semantic['groups']:
            group['record_ids'] = sorted({mapped for (original, category), mapped in report_ids.items()
                                          if original in group['record_ids']})
            group['candidate_ids'] = sorted({mapped for (original, category), mapped in candidate_ids.items()
                                             if original in group['candidate_ids']})
        projected['semantic_alignment'] = semantic
    audit = dict(codebook=copy.deepcopy(_SOLIDIFI_CATEGORIES), reports=links,
                 original_reports=copy.deepcopy(record.get('evidence', [])))
    return projected, dict(record, evidence=reports), audit


def prepare_evidence(record, labels, *, expanded_code_ids=(), identity_maps=None, alignment_k_hop=3,
                     max_ambiguity_sinks=3):
    """Extract target-candidate evidence and return ``{packet, audit}``.

    Only ``packet`` may be transmitted. ``audit`` intentionally retains local
    source/provenance for reproducibility and must never be included in prompts.
    No label truth or prior model prediction participates in extraction.
    """
    configured = set(labels) - {'no_target'}
    if any(not isinstance(label, str) or not _CATEGORY.fullmatch(label) for label in configured):
        raise ValueError('Only SWC, SolidiFI, short_address or legacy benchmark_other labels are supported')
    aligned = align_candidates(record, alignment_k_hop=alignment_k_hop,
                               max_ambiguity_sinks=max_ambiguity_sinks)
    original_reports = copy.deepcopy(record.get('evidence', []))
    record = dict(record, evidence=aligned['normalized_evidence'])
    taxonomy = None
    native = {category for categories in _SOLIDIFI_CATEGORIES.values() for category in categories}
    if configured and configured <= native:
        aligned, record, taxonomy = _solidifi_projection(record, aligned, configured)
    candidates = [c for c in aligned['candidates'] if c['category'] in configured]
    # Build bindings only for selected candidates; other reports remain in audit.
    scoped = dict(aligned, candidates=candidates)
    context = build_shared_context(scoped)
    result = _Projection(aligned, context, candidates, configured, record, expanded_code_ids, identity_maps).build()
    if taxonomy is not None:
        taxonomy['original_reports'] = original_reports
        result['audit']['taxonomy_mapping'] = taxonomy
    result['audit']['original_reports'] = original_reports
    if record.get('static_confirmation') is not None:
        from contract_evidence.confirmations.static_confirmation import attach
        attach(result, record['static_confirmation'])
        validate_packet(result['packet'])
    if record.get('arithmetic_confirmation') is not None:
        from contract_evidence.confirmations.arithmetic_confirmation import attach
        attach(result, record['arithmetic_confirmation'])
        validate_packet(result['packet'])
    if record.get('reentry_confirmation') is not None:
        from contract_evidence.confirmations.reentry_confirmation import attach
        # Scope restrictions inspect true private report semantics, while
        # confirmation's direct grounding uses normalized integrated records.
        confirmation_reports = original_reports
        if taxonomy is not None:
            lineage = defaultdict(list)
            for link in taxonomy['reports']:
                lineage[link['original_report_id']].append(link)
            confirmation_reports = [dict(original, id=link['report_id'], category=link['category'])
                for original in original_reports for link in lineage.get(original['id'],
                    [dict(report_id=original['id'], category=original.get('category'))])]
        attach(result, record['reentry_confirmation'], confirmation_reports)
        validate_packet(result['packet'])
    return result
