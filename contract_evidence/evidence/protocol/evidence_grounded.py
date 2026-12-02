"""Protocol 7: compact evidence, operation binding, preserved assessments."""
import copy
import jsonschema

import contract_evidence.evidence.protocol.evidence_reasoning as v6
import contract_evidence.evidence.runtime.evidence_selection as evidence_selection
from contract_evidence.verification.core.evidence_grounding import (bindings, constraints, validate_assessment, required_protection_witnesses,
                                 arithmetic_reachability_unresolved)
from contract_evidence.evidence.model.evidence_groups import render as base_render, select_packet, references, _order, encode_envelope
from contract_evidence.evidence.model.evidence_focus import focus_packet, reveal_context, closure
from contract_evidence.verification.core.evidence_gap_dependencies import filter_gap_options
from contract_evidence.evidence.model.evidence_normalization import normalize_record
from contract_evidence.evidence.model.evidence_packet import prepare_evidence as extract, validate_packet
from contract_evidence.common.schema import dumps, strict_json
import contract_evidence.verification.effects.evidence_random_outcome as random_outcome

_COMMON = (
    'Verify retained analyzer hypotheses from typed evidence only. Reports are hypotheses, not proof. '
    'For each candidate: identify the bound reported operation; evaluate its conditional risk; '
    'evaluate actual applicable protection under that trigger; cite the facts for each assessment. '
    'Static conditional_risk rules describe a trigger; guards may still block it. For arithmetic, '
    'conditional wrap does not prove operand reachability: unresolved reachability may remain risk unknown. '
    'arithmetic_execution_witnesses supply independently replayed typed inputs, successful checks and a surviving '
    'state result for their exact operation. Cite that witnessed operation when supporting this local finding; '
    'do not request its already resolved risk relation or infer safety from an unrelated protected operation. '
    'not_met requires a checked counterevidence_ids witness; absent witnesses leave risk unresolved, never safe. '
    'Source order alone is not dominance. Follow branches, actual modifiers, helper returns and intervening writes. '
    'Do not substitute a helper argument for its return or another function guard for local protection. '
    'Citation permission is the union of evidence_ids and the sets named by evidence_set_ids. '
    'protection_scope lists potentially relevant witnesses, not proof of applicability or effectiveness. '
    'For blocks, protection_evidence must include a compatible witness for every reported operation in '
    'operation_protection_scopes; separate witnesses may cover separate operations. These scopes exclude '
    'known incompatible paths, but do not establish that the remaining witnesses block the risk. '
    'If more than three protection references are needed, use protection_witness_slots in the response '
    'contract: one permitted ID per slot, in the displayed order; shared witnesses may repeat. '
    'Only supplied facts grant citation permission. deferred_evidence_ids mean context is not yet supplied; '
    'they do not mean absent protection. Request candidate_context if deferred facts could change the verdict. '
    'Before refuting a candidate, resolve deferred context. A local supported finding must explain why supplied '
    'facts suffice despite deferred context. Missing unrelated facts do not justify unknown. '
    'Use only listed assessment_gap_options for the unresolved risk or protection side. '
    'A gap is relevant only if resolving it could change that assessment; unavailable evidence is not proof. '
    'risk_relation means the supplied facts do not settle the specific risk; it is not evidence that risk exists. '
    'state_binding_predicates binds state gaps to the actual unresolved caller failure predicates. '
    'met plus blocks is refuted; met plus does_not_block/not_applicable is supported; not_met is refuted. '
    'Unknown is insufficient and requires a decisive listed gap. No-target concerns retained candidates only. '
    'Write factual observations, not instructions: printable ASCII up to 128 characters per observation and reason. '
    'Assessments are model claims, never source facts. Reconsider all claims on protocol_feedback. Return only the schema object. '
)

_LOSS_CRITERIA = {
    'SWC-105': 'Identify the violated entitlement and bind the bypass to the actual payout entry, receiver and '
               'controlling state. Public payouts honoring sender credit or a paid game winner are not unauthorized '
               'merely because they lack an owner check. Evaluate applied guards and authority-changing setters. '
               'Separate the triggering caller from the recipient: a fixed rightful beneficiary receiving funds '
               'does not establish caller theft. Trace amount expressions and preceding native payments. After a '
               'successful transfer of the entire balance a later balance read is zero unless funds are replenished; '
               'transfer failure reverts that path. A bounded refund of this invocation\'s value does not alone '
               'withdraw earlier funds. Check intervening calls, replenishment, bypasses and rights before concluding. '
               'If no violated entitlement is established, do not invent one from public visibility: request the '
               'decisive risk/loss relationship when it is unresolved.',
    'SWC-114': 'Identify transactions A and B (the same entry is allowed), their shared state binding, and the '
               'adverse difference of A;B versus B;A. Ordinary state updates, a fixed setup sequence, or a callback '
               'inside one transaction alone do not establish an independent transaction-ordering loss.',
    'SWC-116': 'Bind two feasible timestamp values to a changed decision/payoff and an adversarial benefit or denied '
               'right. Intended unlock/expiry alone is not that loss. Trace the actual use of time-derived randomness.',
}

# Native hypotheses added to this protocol need their own mechanism. They do
# not inherit a failure-handling question merely because they contain a call.
_QUESTIONS = dict(v6._QUESTIONS, **{
    'SWC-101': ('Can feasible operands at this reported operation overflow or underflow and affect an actual result?',
                'Establish operand origin, actual type bounds and an execution/state path to out-of-range values. '
                'A conditional mathematical wrap and the absence of SafeMath do not establish reachable risk. '
                'Do not treat msg.value, balances, bounded loop counters or chain values as freely chosen uint256 maxima. '
                'For an unchanged public/external calldata parameter, a concrete value within its declared type '
                'is a feasible input unless supplied entry conditions, prior writes or control flow exclude it. '
                'For example, an unguarded uint8 parameter plus one wraps for input 255 before Solidity 0.8; '
                'a direct returned result is an effect. Do not require a storage-state history for a direct input. '
                'Identify how state reaches the required value, then evaluate prefix guards, reached library checks '
                'and rollback. If operand reachability is unresolved, request state_binding or risk_relation. '
                'Distinguish a supplied conditional trigger from a demonstrated vulnerable execution.'),
    'SWC-105': ('Does the reported payout establish an unauthorized recipient, excess withdrawal, '
                'or another concrete violation of payout rights?',
                'First establish the loss from the actual recipient, amount, funding or credit, '
                'and entry path. Public entry alone does not establish missing authority. '
                'Distinguish construction-time message_sender from the current caller. Merely triggering '
                'payment to a constructor-designated recipient does not establish diversion or loss. '
                'Identify a reachable recipient change, excess payout, repeated credit use, or a '
                'concrete violated release condition. Then assess actual guards and modifiers against '
                'that mechanism. If no violation is established, keep risk unknown and request the '
                'listed risk_relation or other decisive gap. Missing proof is not refutation; an '
                'unresolved applied modifier remains unknown.'),
    'SWC-106': ('Can an unauthorized caller reach the bound native selfdestruct/suicide?',
                'Bind the native balance exit to its entry and receiver. Evaluate caller authorization, '
                'applied modifiers and path restrictions; public visibility alone is not a vulnerability verdict.'),
    'SWC-112': ('Can caller-selected code execute through the bound delegatecall in this contract context?',
                'Bind target origin to the exact delegatecall, then evaluate caller authority and target restrictions. '
                'A require of call success handles failure; it does not authorize successfully executed code. '
                'Do not treat every proxy or an unresolved target as unsafe. A fixed target is not an attacker parameter.'),
})


def prepare_evidence(record, labels, *, alignment_k_hop=3, max_ambiguity_sinks=3):
    normalized, audit = normalize_record(record, labels)
    prepared = extract(normalized, labels, alignment_k_hop=alignment_k_hop,
                       max_ambiguity_sinks=max_ambiguity_sinks)
    full = prepared['packet']
    packet = focus_packet(full)
    for candidate in packet['candidates']:
        if _arithmetic_protection_context(packet, candidate):
            packet, _ = reveal_context(packet, full, candidate['id'])
    prepared['packet'] = packet
    prepared['audit']['report_normalization'] = audit
    return prepared


def _arithmetic_protection_context(packet, candidate):
    """Supply retained context before asking whether an operand guard blocks.

    A syntactically relevant guard is a review opportunity, never a safety
    proof: reversed comparisons, optional checks and intervening writes take
    this same route. Reveal only the candidate's already extracted facts;
    exact request planning and runtime budget gates still precede every call.
    """
    if candidate['category'] != 'SWC-101' or not candidate.get('deferred_evidence_ids'):
        return False
    facts = {f['id']: f for f in v6._facts(packet, candidate)}
    bound = bindings(packet, candidate)
    operands = references([facts[key].get('expression', {}) for key in bound['reported_operations']])
    return any(facts[key]['kind'] == 'guard'
               and references(facts[key].get('condition', {})) & operands
               for key in bound['blocking_protection_scope'])


def instruction(packet, *, assessment_policy=None):
    random_outcome.check_policy(assessment_policy)
    from contract_evidence.verification.core.evidence_semantics import bound_check
    text=_COMMON + ' '.join(c + ': ' + _QUESTIONS.get(c, ('', 'Inspect the specific reported hypothesis.'))[1]
                            for c in sorted({x['category'] for x in packet['candidates']}))
    if any(f.get('state_lifecycle') for f in packet['evidence']):
        text+=(' state_lifecycle.initialization records declaration-time values, before constructor writes. '
               'writes are syntactic construction/runtime observations, not a reachable trace. '
               'value_status=invariant certifies a fixed scalar only after successful simple construction; '
               'unknown leaves the current value unresolved. Initial values alone are not arbitrary entry values. '
               'unknown_effects and declaring_contract scope prevent completeness claims; aliases, calls and inheritance '
               'may change storage. Conditional guard witnesses are not actual initial values. ')
    if any(c['category']=='SWC-105' for c in packet['candidates']):
        text+=' SWC-105: '+_LOSS_CRITERIA['SWC-105']
        text+=(' For a compiler-bound native Ether send/transfer, recipient execution does not establish '
               'the caller entitlement. Assess authorization at the payout entry using its guards, '
               'credit accounting and amount; retain unknown for an unresolved entitlement relationship. ')
        text+=(' payout_context binds the actual receiver and amount. A current-call-value refund does not '
               'by itself establish unauthorized loss or safety. Assess payout_authority_guard on the actual '
               'branch; a failure check cannot replace the caller restriction. ')
        if any(f.get('current_call_value_shape')=='single_entry_exact_forward' for f in packet['evidence']):
            text+=(' current_call_value_shape=single_entry_exact_forward records a fully checked source '
                   'containing one exact native payout of this invocation\'s message_value. If that payout '
                   'is in counterevidence_ids, cite it for risk=not_met on the local withdrawal of earlier '
                   'funds. This funding relation is not a blocking guard, an entitlement finding or a '
                   'whole-contract safety verdict. Other payout shapes retain their ordinary uncertainty. ')
    if any(c['category']=='SWC-104' for c in packet['candidates']):
        text+=(' result_guard_evaluations substitute FALSE into the bound success flag, accounting for writes '
               'and optional checks. A rejecting check is not an ignored result. If unresolved_result_guard_ids '
               'are supplied, protection is unknown: request their control_flow gap. Only complete blocking '
               'proofs establish mandatory rollback; lexical occurrence alone does not. ')
    if any(c['category']=='SWC-101' for c in packet['candidates']):
        text+=(' reported_arithmetic_rollback certifies that a check rejects wrapped arithmetic before commit. '
               'Conditional arithmetic wrap can be met while this exact rollback blocks the reported defect. ')
    if any(constraints(packet,c).get('state_guard_risk_state_ids') for c in packet['candidates']):
        text+=(' state_guard_counterexamples give conditional values, not reachable states. '
               'state_guard_risk_state_ids allow risk=unknown with a state_binding gap affecting risk '
               'when actual operand reachability is decisive. A resolved protection comparison does not '
               'resolve that risk gap. Independent policies and later rollback remain separate. ')
    if any(constraints(packet,c).get('fixed_state_arithmetic_evaluations') for c in packet['candidates']):
        text+=(' fixed_state_arithmetic_evaluations use certified invariant scalar operands, not arbitrary SAT values. '
               'out_of_range describes the actual wrap if the bound operation executes. resolved_risk_state_ids '
               'settle those operand-value questions: do not request the same state_binding as a missing risk fact. '
               'This does not certify guard passage, absence of rollback or path reachability; assess protection separately. ')
    loss_categories={c['category'] for c in packet['candidates']} & {'SWC-116'}
    if loss_categories:
        text+=' '.join(' '+c+': '+_LOSS_CRITERIA[c] for c in sorted(loss_categories))
        text+=(' For these categories, loss_claim is required during candidate verification. For risk=met, '
               'bind affected entry/effect IDs and give reference_scenario, changed_scenario and the concrete loss. '
               'For SWC-116 hold caller, inputs and initial state fixed; change only feasible time. '
               'loss_policy lists possible dependencies, not proven execution or harm. A clock read, log record, '
               'ordinary expiry or shared-state update alone is not loss. Cite a feasible adverse outcome or keep '
               'risk unknown and request loss_mechanism/context. Missing loss evidence is not a safety proof. '
               'For risk=not_met or unknown use mechanism=unestablished; not_met still requires contrary facts. '
               'Use at most80 printable ASCII characters in each loss scenario and loss statement. ')
    obligations=[o for c in packet['candidates'] for o in constraints(packet,c).get('protection_obligations',[])]
    if any(o['rule']=='reported_result_guard' for o in obligations):
        text+=(' reported_result_guard binds a check to this exact call instance. Assess and cite it; '
               'the return is not ignored. An if of success can handle failure by skipping success-only '
               'accounting. Lack of revert alone is not an unchecked-return bug. Check subsequent effects separately. ')
    if any(o['rule']=='reported_callback_guard' for o in obligations):
        text+=(' reported_callback_guard binds an actual applied modifier to the reported callback. '
               'Assess its same-symbol boolean check, acquisition, continuation and release; cite its guard_id '
               'for blocks or does_not_block, and do not call it absent. The observed structure is not a '
               'global protection proof. callback_guard_context_required requires an insufficient assessment '
               'and only candidate_context requests until deferred context is supplied. Keep risk or protection '
               'unknown as appropriate; after expansion assess callback-time state and possible bypass. ')
    if any(constraints(packet,c).get('credit_relations') for c in packet['candidates']):
        text+=(' credit_relations describe possible conditional loss: repeated payment without consuming credit, or '
               'amount greater than credit admitted by a lower bound. Check actual entry guards and rollback. '
               'An upper bound in another entry is not a guard here; native transfer is not authorization. '
               'A sender-indexed integer is not necessarily deposit entitlement; establish that relationship from facts. '
               'Use funding/positive-credit preconditions explicitly, not as observed facts. These relations do not '
               'force risk=met or close state/risk gaps; retain unknown if entitlement or reachability is unresolved. ')
    if any(o['rule']=='same_slot_debit_precedes_callback' for o in obligations):
        text+=(' protection_obligations identify a same-slot balance debit preceding the reported callback. '
               'Evaluate its path and intervening writes explicitly; do not call protection absent. '
               'A debit that takes effect before callback reduces the balance checked on recursive entry. '
               'This is not proof against every reentry mechanism. Request relevant deferred context if needed. ')
    if any(o['rule']=='native_entry_authority_guard' for o in obligations):
        text+=(' A native_entry_authority_guard is an actual caller/target restriction, distinct from call-result checks. '
               'Assess and cite its guard_id. Under the unauthorized-caller hypothesis, a require equating message_sender '
               'to a fixed authorized address rejects other callers. Check its path and any bypass; do not call this guard absent '
               'or dismiss it because the entry is public or because a different guard only checks call success. '
               'A caller-supplied comparison target or mutable authority may need additional evidence; these obligations '
               'are review requirements, not automatic safety verdicts. ')
    native=[bound_check(packet,c) for c in packet['candidates']]
    native=[op for op in native if op is not None]
    if native:
        text+=(' Native failure_check concerns only the bound SWC-104 call returning false. '
               'unknown or not_proven establishes neither safety nor vulnerability. '
               'predicate_values evaluates actual helper returns on explored paths reaching that guard, not helper arguments. '
               'True require/assert passes, false aborts when reached; null is unknown. This is not proof of reaching every guard. ')
    proofs=[p for c in packet['candidates'] for p in constraints(packet,c)['blocking_proofs']]
    if any(p['rule']=='private_failure_return_skips_effects' for p in proofs):
        text+=(' A private_failure_return_skips_effects proof follows the exact false Boolean through the '
               'complete private helper and every compiler-bound caller. Failure returns normally but skips '
               'all caller success effects; complete modifier continuations have no suffix effects. '
               'For that local SWC-104 candidate cite the final return witness and use blocks/refuted after '
               'resolving deferred context. This proves checked failure handling, not mandatory rollback. ')
    if any(f.get('failure_context') for f in packet['evidence']):
        text+=(' A listed completed_terminal_failure_prefixes relation follows the complete direct caller '
               'chain and modifier continuations for this operation. Its excluded predicates and prefix '
               'effects already completed before the assumed failed call; they cannot check its false '
               'result. Empty terminal continuations provide no later result check. Assess remaining '
               'operation-specific protection facts; the relation itself is not a vulnerability verdict. ')
    if any(f.get('predicate_completions') for f in packet['evidence']):
        text+=(' A listed completed_entry_predicate_query relation binds a helper return used only by '
               'an already-completed entry predicate. Its exact protection-side call_target gap is closed '
               'under the reported call-executed-and-failed premise. Follow assessment_gap_options; '
               'risk-side dependencies and other queries remain separate. This relation alone does not '
               'establish the candidate verdict or remove later result checks. ')
    if any(p['rule']=='typed_expression_arithmetic_in_range' for p in proofs):
        text+=(' A typed_expression_arithmetic_in_range proof checks the exact reported operation using compiler '
               'value ranges. Cite its operation and use blocks/refuted for that local arithmetic question. '
               'This state describes an in-range result, not a guard in the source. Successful nested modulo '
               'evaluation requires a nonzero divisor; no nonzero-divisor or whole-entry safety proof is supplied. '
               'Keep separate modulo/division and other candidate questions independent. ')
    if any(p['rule']=='invariant_state_arithmetic_in_range' for p in proofs):
        text+=(' An invariant_state_arithmetic_in_range proof binds the reported operation to certified constant '
               'storage operands after construction. Those actual operands cannot wrap. Cite its operation witness '
               'and assess protection as blocks; this protocol state expresses in-range arithmetic, not a guard '
               'that exists in the source. It is not a whole-contract safety or exploit claim. ')
    if any(p['rule']=='fixed_sender_gate_before_native_effect' for p in proofs):
        text+=(' A fixed_sender_gate_before_native_effect proof checks complete acyclic entry paths without modifiers. '
               'Every sender different from the fixed address is excluded before this specific native effect. '
               'For this unauthorized-caller hypothesis cite its guard witness and assess protection as blocks. '
               'This does not claim arbitrary target-code safety or security after an authorized key is compromised. ')
    if any(p['rule']=='guarded_unsigned_subtraction_in_range' for p in proofs):
        text+=(' A guarded_unsigned_subtraction_in_range proof establishes that the bound operation cannot execute '
               'with its left operand below its right operand under the actual path conditions. '
               'Cite its guard witness and assess protection as blocks; an assumed overflow input is not a reachable input. ')
    if any(p['rule']=='reported_failure_aborts' for p in proofs):
        text+=(' A reported_failure_aborts proof in the nonempty blocking_proofs list on a candidate card '
               'confirms that specific reported failure must abort. '
               'For that candidate cite the proof operation ID for protection; resolve its deferred context before refuting. '
               'The confirmation does not apply to another candidate or vulnerability category. ')
    if any(p['rule']=='reported_arithmetic_in_range' for p in proofs):
        text+=(' A reported_arithmetic_in_range proof confirms only its bound SWC-101 operation, or the arithmetic '
               'of its compiler-resolved pure call target, stays in range on all modeled entry paths. '
               'For that candidate assess protection as blocks, cite the proof operation, and resolve deferred context '
               'before refuting. Other operations and categories receive no such confirmation. ')
    if any(constraints(packet,c).get('reentry_check_evaluations') for c in packet['candidates']):
        text+=(' Native reentry_check is scoped to repeat Ether withdrawal at its bound call. '
               'mutex verifies the actual same lock across state-reading/writing and calling entries; '
               'prepaid_balance verifies that committed sender credit plus payouts cannot exceed entry credit '
               'plus received Ether across all relevant writers/entries, with no later credit writes. '
               'For a repeat-withdrawal hypothesis, use these checked facts when assessing protection and cite '
               'the checked operation. They are not automatic verdicts for generic SWC-107: read-only oracle '
               'or other cross-contract claims remain separate. Do not invent a missing lock/debit applicability '
               'gap for the property already checked; resolve genuine deferred context before refuting. '
               'Use reentry_claim_policy to bind a typed loss mechanism to its exact operation_ids and entry_ids. '
               'For ether_repeat_withdrawal the loss means payouts exceeding committed credit, not merely a callback. '
               'A blocks_same_mechanism relation cannot coexist with does_not_block/not_applicable or supported. '
               'Select this mechanism only if it expresses the retained hypothesis. Report-specific unmodeled claims '
               'disable this narrowing. Otherwise select unresolved_reentry and request reentry_mechanism. '
               'When callback_guard_context_required is set, unresolved_reentry instead requests candidate_context '
               'first; expanding context does not establish a loss mechanism or authorize a repeat-withdrawal claim. '
               'This unresolved alternative is not safety and is not proof of an exploit. ')
    if any(constraints(packet,c).get('causal_relations') for c in packet['candidates']):
        text += (' Follow causal_relations by exact symbol IDs. An authority setter assigning message_sender makes '
                 'that same sender pass the matching equality check after the setter; evaluate whether the setter '
                 'is callable and whether another guard or overwrite blocks the sequence. Do not request a concrete '
                 'address when this symbolic relation settles the comparison. For cached-credit callbacks, distinguish '
                 'the credit state, cached amount, and returned success flag: they are different symbols. The callback '
                 'precedes the returned flag and continuation; a successful-return require or later clear alone is not '
                 'a reentry blocker. nonblocking_ids cannot alone justify blocks. Preconditions are explicit assumptions, '
                 'not deployment reachability certificates. Preserve real entry protections and decisive missing facts. ')
    if any(t['rule'] == 'sender_controls_authority_after_setter' for c in packet['candidates']
           for t in constraints(packet,c).get('causal_relations', {}).get('traces', [])):
        text += (' For an authority trace, guard_binding connects the modifier guard to the payout entry through '
                 'application_ids. Different guard_function_id and entry_function_id do not make an applied modifier '
                 'irrelevant. Evaluate that applied equality after the setter: it is satisfied by the attacker, so '
                 'explain a bypassed authorization check, not an absent modifier. Assess setter access separately. '
                 'payout_receiver identifies the transfer/send recipient; value arguments are amounts, never a second recipient. '
                 'Use short complete observations, starting with the decisive bound relationship. ')
    if assessment_policy is not None and any(c['category']=='SWC-120' for c in packet['candidates']):
        text += (' assessment_policy=' + assessment_policy + '. Every SWC-120 risk_status=met requires '
            'randomness_claim with one supplied source/outcome case and its exact dependency_ids, '
            'including met with blocking or unknown protection. outcome_observation is 1-80 printable '
            'ASCII characters describing actual local random generation/use. Possible dependencies do '
            'not prove randomness, feasibility, mathematical sensitivity or exploitation. Private returned '
            'generators count without public reachability or payout. Discarded sources, unused locals and '
            'unrelated constant returns do not count. persistent_random_decision binds a constructor seed '
            'through the same scalar state to a later guarded payment; construction does not discard stored entropy. '
            'Check this supplied trace and actual guards before claiming that no consumer exists. '
            'These are possible dependencies, not proof of exploitability or current state invariants. '
            'No supplied case leaves mechanism unestablished '
            'and risk unknown with risk_relation or candidate_context; it never proves risk not_met. ')
    return text


_instruction_for_packet = instruction


def _modifier_complete(fact, facts):
    alternatives = fact.get('alternatives', [])
    continuation = fact.get('continuation_function_id') or fact.get('continuation_guard_id')
    return (fact.get('resolution') == 'resolved' and continuation in facts and bool(alternatives)
            and all(a.get('binding_status') == 'bound_syntax' and a.get('target_function_id') in facts
                    and a.get('placeholder_count', 0) > 0 and bool(a.get('placeholders'))
                    and bool(a.get('segments')) for a in alternatives))


def state_gap_dependencies(packet, candidate):
    """Bind SWC-104 state gaps to a supplied unresolved failure predicate.

    The call is assumed to have executed: pre-entry authorization cannot decide
    its failure continuation. Follow bound callers, after-placeholder modifier
    code, helper return expressions and local definitions for later predicates.
    """
    if candidate['category']=='SWC-101':
        from contract_evidence.verification.core.evidence_semantics import arithmetic_state_dependencies
        return arithmetic_state_dependencies(packet,candidate)
    if candidate['category'] != 'SWC-104': return None
    from contract_evidence.verification.core.evidence_semantics import bound_check
    facts = {f['id']: f for f in v6._facts(packet, candidate)}
    bound = bindings(packet, candidate)
    operations = [facts[k] for k in bound['reported_operations']]
    if not operations: return None
    if any(f.get('missing_kind') == 'unresolved_control_flow' for f in facts.values()): return None
    for row in candidate.get('operation_inventory', []):
        if row['function_id'] in bound['function_scope'] and row['indexed_operation_count'] > sum(
                f.get('kind') == 'operation' and f.get('function_id') == row['function_id'] for f in facts.values()):
            return None
    frontiers = {}
    for op in operations:
        fid = op['function_id']; frontiers[fid] = min(frontiers.get(fid, op['order']), op['order'])
    channels = [f for f in facts.values() if f.get('kind') == 'call_relation'
                and f.get('resolution') == 'resolved' and f.get('binding_basis') == 'compiler_ast']
    # Caller guards after an internal helper returns are part of continuation.
    changed = True
    while changed:
        changed = False
        for call in channels:
            targets = [a['target_function_id'] for a in call.get('alternatives', [])
                       if a.get('binding_status') == 'bound_syntax']
            if any(t in frontiers and facts.get(t, {}).get('visibility') not in ('public', 'external') for t in targets):
                fid = call['function_id']; order = call['order']
                if fid not in frontiers or order < frontiers[fid]: frontiers[fid] = order; changed = True
    after_modifier_sites = set()
    for f in facts.values():
        if f.get('guard_kind') != 'modifier_application' or f.get('function_id') not in frontiers: continue
        for alt in f.get('alternatives', []):
            if alt.get('binding_status') != 'bound_syntax': continue
            for segment in alt.get('segments', []):
                if segment.get('phase') != 'after_placeholder': continue
                for oid in segment.get('operation_ids', []):
                    operation = facts.get(oid, {})
                    after_modifier_sites.add((operation.get('function_id'), operation.get('order')))
    # A helper invoked after the failed call may itself revert, even when it
    # returns no value. Keep these predicates and recursively called helpers.
    changed = True
    while changed:
        changed = False
        for call in channels:
            if not (call.get('function_id') in frontiers and call.get('order', -1) > frontiers[call['function_id']]
                    or (call.get('function_id'), call.get('order')) in after_modifier_sites): continue
            for alt in call.get('alternatives', []):
                target = alt.get('target_function_id')
                if alt.get('binding_status') == 'bound_syntax' and target not in frontiers:
                    frontiers[target] = -1; changed = True
    settled = set()
    native = bound_check(packet, candidate)
    if native:
        for row in native.get('failure_check', {}).get('predicate_values', []):
            values = row.get('condition_values', [])
            if values and all(type(x) is bool for x in values): settled.add(row['guard_id'])
    predicates = [f for f in facts.values() if f.get('kind') == 'guard' and 'condition' in f
                  and f['id'] not in settled and (
                      f.get('function_id') in frontiers and f.get('order', -1) > frontiers[f['function_id']]
                      or (f.get('function_id'), f.get('order')) in after_modifier_sites)]
    result = {}
    for predicate in predicates:
        pending = [(predicate.get('condition', {}), predicate)]
        seen = set(); symbols = set()
        while pending:
            expression, use = pending.pop()
            marker = (use.get('id'), repr(expression))
            if marker in seen: continue
            seen.add(marker)
            refs = references(expression); symbols.update(refs)
            for call in channels:
                for alt in call.get('alternatives', []):
                    if alt.get('binding_status') != 'bound_syntax' or alt.get('target_function_id') != use.get('function_id'): continue
                    for binding in alt.get('argument_bindings', []):
                        if references(binding.get('parameter', {})) & refs:
                            pending.append((binding.get('argument', {}), call))
            for fact in facts.values():
                expr = fact.get('expression', {}); operands = expr.get('operands', [])
                if (fact.get('function_id') == use.get('function_id')
                        and fact.get('order', -1) < use.get('order', -1)
                        and expr.get('kind') == 'assignment' and len(operands) == 2
                        and references(operands[0]) & refs):
                    pending.append((operands[1], fact))
            # A resolved condition helper's returned state matters; its argument
            # is not automatically its return. Keep all actual return paths.
            for call in channels:
                if (call.get('function_id') != use.get('function_id')
                        or call.get('order', -1) > use.get('order', -1) + 1): continue
                relevant = (call['id'] in use.get('condition_dependency_ids', [])
                            or any(a.get('target_function_id') in refs for a in call.get('alternatives', []))
                            or call.get('order') == use.get('order'))
                if not relevant: continue
                for alt in call.get('alternatives', []):
                    if alt.get('binding_status') != 'bound_syntax': continue
                    target = alt['target_function_id']
                    for returned in facts.values():
                        if returned.get('function_id') == target and returned.get('effect') == 'function_return':
                            pending.append((returned.get('expression', {}), returned))
        for fact in facts.values():
            if fact.get('kind') == 'state_relation' and fact.get('state_id') in symbols:
                result.setdefault(fact['id'], []).append(predicate['id'])
    return result


def gap_options(packet, candidate):
    from contract_evidence.verification.core.evidence_semantics import resolved_predicate_dependencies
    resolved=resolved_predicate_dependencies(packet,candidate)
    facts = {f['id']: f for f in v6._facts(packet, candidate)}
    from contract_evidence.verification.execution.evidence_reentry_claims import policy,request_options
    native=policy(packet,candidate)
    rules=constraints(packet,candidate)
    if rules.get('arithmetic_execution_witnesses'):return []
    if any(p['rule']=='typed_expression_arithmetic_in_range' for p in rules['blocking_proofs']):return []
    if (any(p['rule']=='private_failure_return_skips_effects' for p in rules['blocking_proofs'])
            and not candidate.get('deferred_evidence_ids')):return []
    closed=rules.get('causal_relations',{}).get('closed_gaps',[])
    bound = bindings(packet, candidate)
    ops = [facts[k] for k in bound['reported_operations']]
    discarded = (candidate['category'] == 'SWC-104' and bool(ops)
                 and all(o.get('result_binding', {}).get('status') == 'discarded' for o in ops))
    state_dependencies = state_gap_dependencies(packet, candidate)
    options = []
    for option in v6.gap_options(packet, candidate):
        if option in closed:continue
        if (option['kind']=='source_location'
                and option['evidence_id'] in rules.get('resolved_location_report_ids', [])):continue
        if option['kind'] == 'state_binding' and state_dependencies is not None and option['evidence_id'] not in state_dependencies:
            continue
        fact = facts[option['evidence_id']]
        # Under the stated call-failure trigger, unrelated public functions
        # cannot determine the reported call's local failure continuation.
        # Other categories may need cross-entry state/risk reasoning.
        if (candidate['category'] == 'SWC-104' and ops and fact.get('function_id')
                and fact['function_id'] not in bound['function_scope']): continue
        if option['kind']=='call_target' and option['evidence_id'] in resolved:continue
        if (option['kind']=='call_target' and fact.get('kind')=='call_relation'
                and any(t['rule']=='caller_parameter_delegatecall' and fact['id'] in t['evidence']
                        for t in rules['conditional_risk'])):
            # Under this exact caller-selected-code trigger, the future target
            # body cannot establish caller entitlement. Separate permission
            # calls, fixed/unknown targets and incomplete bindings stay open.
            continue
        if (candidate['category']=='SWC-105' and option['kind']=='call_target'
                and fact.get('binding_basis')=='compiler_ast' and fact.get('resolution')=='external_boundary'):
            boundary=fact.get('external_boundary',{})
            # Only the reported native payout is narrowed. A separate external
            # permission check or a token method still requires its own body.
            if (boundary.get('operation') in ('send','transfer')
                    and boundary.get('receiver_basis') in ('builtin_address','explicit_address_cast',
                                                          'address_declaration','address_state_declaration')
                    and any((o.get('function_id'),o.get('order'))==(fact.get('function_id'),fact.get('order'))
                            and o.get('indexing_mode')=='ast'
                            and o.get('expression',{}).get('callee',{}).get('role')==boundary['operation']
                            for o in ops)):
                continue
        if option['kind'] == 'modifier_binding' and _modifier_complete(fact, facts): continue
        if discarded and option['kind'] == 'call_target' and fact.get('resolution') == 'external_boundary': continue
        if discarded and option['kind'] == 'expression_structure' and fact.get('operation') == 'external_call' and fact not in ops: continue
        if option['kind'] == 'type_semantics' and fact.get('expression', {}).get('type_family') in ('unsigned_integer', 'signed_integer') and type(fact['expression'].get('bits')) is int:
            continue
        options.append(option)
    if candidate.get('deferred_evidence_ids'):
        reports = sorted((k for k in candidate['evidence_ids'] if facts[k]['kind'] == 'report'), key=_order)
        if native:options.extend(request_options(native,'candidate_context'))
        else:
            # Context belongs to the candidate, not to a positional report.
            # Other groups may reorder references before an accepted request
            # is replayed; every owned report remains an equivalent anchor.
            options.extend(dict(kind='candidate_context', evidence_id=key) for key in reports)
    if native:
        options.extend(request_options(native,'reentry_mechanism'))
    if candidate['category']=='SWC-116':
        options.extend(dict(kind='loss_mechanism',evidence_id=k) for k in candidate['evidence_ids'] if facts[k]['kind']=='report')
    elif (not rules['conditional_risk'] or arithmetic_reachability_unresolved(candidate, rules)) and not rules['blocking_proofs'] and not rules['counterevidence_ids']:
        # A missing contrary proof must not force risk=met. No local provider
        # invents this relation; an unestablished assessment stops insufficient.
        options.extend(dict(kind='risk_relation',evidence_id=k) for k in candidate['evidence_ids'] if facts[k]['kind']=='report')
    options.extend(dict(kind='control_flow',evidence_id=k) for k in sorted({r['guard_id'] for r in rules.get('unresolved_result_guard_operations',[])})
                   if dict(kind='control_flow',evidence_id=k) not in options)
    return options


def validate_requests(requests, packet, candidate, verdict):
    from contract_evidence.evidence.runtime.evidence_supplement import validate_requests as validate
    return validate(requests, packet, candidate, verdict, option_provider=gap_options)


def assessment_gap_options(packet,candidate,affects,*,options=None,rules=None):
    """Resolve only the assessment side certified by the available evidence."""
    if options is None:options=gap_options(packet,candidate)
    if rules is None:rules=constraints(packet,candidate)
    closed=rules.get('resolved_'+affects+'_state_ids',[])
    return [o for o in filter_gap_options(options,affects)
            if not (o['kind']=='state_binding' and o['evidence_id'] in closed)
            and dict(o, affects=affects) not in rules.get('completed_assessment_gaps', [])]


def render(packet, labels, instruction, feedback=None, *, execution_order=False, input_encoding=None, assessment_policy=None):
    random_outcome.check_policy(assessment_policy)
    validate_packet(packet)
    # Group plans may pass the full packet's instruction. Scope mechanisms and
    # symbolic premises to the actual retained group, including supplements.
    messages = base_render(packet, labels, _instruction_for_packet(packet, assessment_policy=assessment_policy), feedback, execution_order=False)
    data = strict_json(messages[1]['content'])
    # Inventory is internal routing provenance, not execution or safety evidence.
    # Keep it in the audited packet and use it to compute the advertised gaps.
    for candidate in data['evidence']['candidates']:
        candidate.pop('operation_inventory', None)
    data['reasoning_cards'] = [dict(candidate_id=c['id'], category=c['category'],
        trigger=_QUESTIONS.get(c['category'], ('Inspect the reported hypothesis.', ''))[0],
        operation_bindings={k:v for k,v in bindings(packet,c).items()
            if k in ('reported_operations','root_functions','protection_scope','operation_protection_scopes')
            or k=='protection_path_exclusions' and v},
        constraints={k:v for k,v in constraints(packet,c).items()
            if k=='conditional_risk' or v},
        decisive_gap_options=gap_options(packet, c),
        assessment_gap_options={side:assessment_gap_options(packet,c,side)
                                for side in ('risk','protection')},
        state_binding_predicates=state_gap_dependencies(packet, c)) for c in packet['candidates']]
    if assessment_policy is not None:
        data['assessment_policy'] = assessment_policy
        for card, candidate in zip(data['reasoning_cards'], packet['candidates']):
            bound = random_outcome.policy(packet, candidate)
            if bound is not None: card['randomness_outcomes'] = bound
    from contract_evidence.evidence.protocol.evidence_response_contract import response_contract
    data['response_contract'] = response_contract(response_format(packet, labels, assessment_policy=assessment_policy))
    messages[1]['content'] = encode_envelope(data, input_encoding=input_encoding)
    return messages


def response_format(packet, labels, *, assessment_policy=None):
    random_outcome.check_policy(assessment_policy)
    from contract_evidence.evidence.runtime.evidence_inference import _object, _references, REASON_PATTERN
    checks = {}
    for candidate in packet['candidates']:
        facts = v6._facts(packet, candidate); own = candidate['evidence_ids']
        semantic = [f['id'] for f in facts if f['kind'] in ('operation', 'call_relation', 'state_relation', 'library_summary')]
        concrete = [f['id'] for f in facts if f['kind'] not in ('report', 'missing_fact', 'function')]
        bound = bindings(packet, candidate)
        rules = constraints(packet, candidate)
        loss=rules.get('loss_policy')
        random_bound=random_outcome.policy(packet,candidate) if assessment_policy else None
        counterevidence_ids = rules['counterevidence_ids']
        proof_ids = [p['evidence_ids'][-1] for p in rules['blocking_proofs']]
        options = gap_options(packet, candidate)
        def refs(ids, minimum=0, required=(), allowed=None, also_required=(), required_groups=()):
            result = _references(ids); result['minItems'] = minimum
            # Permission and list capacity are separate: existing responses may
            # repeat a valid ID, and the parser does not forbid duplicates.
            allowed = ids if allowed is None else allowed
            result['items'] = dict(type='string', enum=list(allowed)) if allowed else False
            groups = ([required] if required else []) + ([also_required] if also_required else [])
            groups.extend(required_groups)
            groups = sorted({frozenset(group).intersection(allowed) for group in groups},
                            key=lambda group: (len(group), sorted(group)))
            if any(not group for group in groups):
                return False
            # Requiring a narrower group also satisfies its supersets. This
            # avoids multiplying alternatives for identical/shared scopes.
            groups = [group for index, group in enumerate(groups)
                      if not any(other <= group for other in groups[:index])
                      and not (minimum > 0 and group == frozenset(allowed))]
            choices = [result]
            for group in groups:
                expanded = []
                for choice in choices:
                    prefix = choice.get('prefixItems', [])
                    if any(set(item['enum']) <= group for item in prefix[:choice['minItems']]):
                        expanded.append(choice)
                        continue
                    # Put all witness groups inside each bounded prefix
                    # alternative: XGrammar cannot intersect array siblings.
                    for position in range(result['maxItems']):
                        both = copy.deepcopy(choice)
                        prefix = both.setdefault('prefixItems', [])
                        while len(prefix) <= position:
                            prefix.append(copy.deepcopy(result['items']))
                        permitted = [key for key in prefix[position]['enum'] if key in group]
                        if not permitted:
                            continue
                        prefix[position] = dict(type='string', enum=permitted)
                        both['minItems'] = max(both['minItems'], position + 1)
                        expanded.append(both)
                choices = list({dumps(choice): choice for choice in expanded}.values())
            if len(groups) > result['maxItems']:
                # Keep every legacy short ordering. Larger certificates use one
                # slot per independent requirement, with shared IDs repeatable.
                # This can express every satisfiable coverage obligation without
                # enumerating factorially many permutations of a long array.
                choices.append(dict(type='array', minItems=len(groups), maxItems=len(groups),
                    prefixItems=[dict(type='string', enum=sorted(group)) for group in groups], items=False))
            if not choices:
                return False
            return choices[0] if len(choices) == 1 else dict(anyOf=choices)
        states = [('met', 'does_not_block', 'supported', None), ('met', 'not_applicable', 'supported', None),
                  ('not_met', 'not_applicable', 'refuted', None), ('met', 'blocks', 'refuted', None)] if semantic else []
        if options:
            states.append(('unknown', 'not_applicable', 'insufficient', 'risk'))
            if semantic: states.append(('met', 'unknown', 'insufficient', 'protection'))
        if rules.get('arithmetic_execution_witnesses'):
            states=[state for state in states if state[2]=='supported']
        if rules.get('unresolved_result_guard_ids'):
            states=[('met','unknown','insufficient','protection')]
            options=[o for o in options if o['kind']=='control_flow'
                     and o['evidence_id'] in rules['unresolved_result_guard_ids']]
        elif rules.get('result_guard_support_operation_ids'):
            states=[s for s in states if s[2]!='refuted']
        if rules['blocking_proofs']:
            if candidate.get('deferred_evidence_ids'):
                states=[('met','unknown','insufficient','protection')]
                options=[o for o in options if o['kind']=='candidate_context']
            else:
                states=[('met','blocks','refuted',None)]
        if rules.get('mechanism_absence_proofs'):
            if candidate.get('deferred_evidence_ids'):
                states = [('unknown', 'not_applicable', 'insufficient', 'risk')]
                options = [o for o in options if o['kind'] == 'candidate_context']
            else:
                states = [('not_met', 'not_applicable', 'refuted', None)]
        if rules.get('unlocated_call_report_ids'):
            states = [('unknown', 'not_applicable', 'insufficient', 'risk')]
            options = [o for o in options if o['kind'] == 'source_location'
                       and o['evidence_id'] in rules['unlocated_call_report_ids']]
        from contract_evidence.verification.execution.evidence_reentry_claims import policy,variants,claim_schema,request_options
        native=policy(packet,candidate)
        specs=(variants(native) if native else [dict(state=s,mechanism=None) for s in states])
        choices = []
        for spec in specs:
            risk,protection,verdict,affects=spec['state']
            random_claim=random_outcome.claim_schema(random_bound,risk) if random_bound else None
            if random_bound and random_claim is None:continue
            if rules.get('callback_guard_context_required') and (verdict!='insufficient' or not affects):
                continue
            from contract_evidence.verification.effects.evidence_loss import claim_schema as loss_schema
            claim=loss_schema(loss,risk) if loss else None
            if loss and claim is None:continue
            current_options=(request_options(native,spec['gap'])
                             if native and spec['gap'] else options)
            if rules.get('callback_guard_context_required'):
                current_options=[o for o in current_options if o['kind']=='candidate_context']
                if not current_options:continue
            if affects and not native:
                current_options=assessment_gap_options(packet,candidate,affects,options=current_options,rules=rules)
                if not current_options:continue
            if rules['conditional_risk'] and risk != 'met':
                if risk!='unknown':continue
                current_options=[o for o in current_options if
                                 o['kind']=='state_binding' and o['evidence_id'] in rules.get('state_guard_risk_state_ids',[])
                                 or arithmetic_reachability_unresolved(candidate, rules) and o['kind']=='risk_relation']
                if not current_options:continue
            if risk=='met' and protection=='not_applicable' and rules.get('protection_obligations'):continue
            if (risk=='met' and protection=='not_applicable'
                    and rules.get('causal_relations',{}).get('conditional_evaluations')):continue
            if candidate.get('deferred_evidence_ids') and verdict == 'refuted': continue
            if risk == 'not_met' and not counterevidence_ids: continue
            protection_ids = (bound['blocking_protection_scope'] if protection == 'blocks' else
                              bound['protection_scope'] if protection == 'does_not_block'
                              else [k for k in concrete if k in bound['assessment_scope']])
            if protection=='blocks':
                disproved={k for row in rules.get('guard_counterexamples',[])+rules.get('state_guard_counterexamples',[])
                           for k in row['evidence_ids']}
                protection_ids=[k for k in protection_ids if k not in disproved]
                if rules.get('guard_counterexamples'):
                    protection_ids=[k for k in protection_ids if k in rules['guard_counterexample_blocking_ids']]
            if protection in ('blocks', 'does_not_block') and not protection_ids: continue
            causal_excluded = set(rules.get('causal_relations', {}).get('nonblocking_ids', [])) | set(rules.get('nonblocking_protection_ids', []))
            causal_witnesses = [k for k in protection_ids if k not in causal_excluded]
            if protection == 'blocks' and causal_excluded and not causal_witnesses: continue
            entry_guards = required_protection_witnesses(rules,protection)
            if protection in ('blocks','does_not_block') and entry_guards:
                entry_guards=[k for k in entry_guards if k in protection_ids]
                if not entry_guards:continue
            operation_groups = (list(bound['operation_protection_scopes'].values())
                                if protection == 'blocks' else ())
            protection_witness = refs(concrete, 1 if protection in ('blocks', 'does_not_block') else 0,
                entry_guards if entry_guards and protection in ('blocks','does_not_block') else
                (native['operation_ids'] if native else proof_ids or
                 (causal_witnesses if causal_excluded else [])) if protection == 'blocks' else (),
                allowed=protection_ids,
                also_required=native['operation_ids'] if native and protection=='blocks' and entry_guards else (),
                required_groups=operation_groups)
            if protection_witness is False:
                continue
            missing = dict(type='array', maxItems=0, items=False)
            if affects:
                missing = dict(type='array', minItems=1, maxItems=2, items=dict(anyOf=[_object({
                    **{k: dict(type='string', enum=[v]) for k, v in o.items()},
                    'affects': dict(type='string', enum=[affects])}) for o in current_options]))
            support_ops=([row['operation_id'] for row in rules['arithmetic_execution_witnesses']]
                         if rules.get('arithmetic_execution_witnesses') else
                         rules.get('result_guard_support_operation_ids',bound['reported_operations']))
            witness = refs(own, 0 if affects else 1,
                           support_ops if verdict=='supported' else ())
            if not affects:
                # XGrammar does not intersect array siblings of anyOf. Put the
                # semantic-first rule inside every required-witness alternative.
                for option in witness.get('anyOf',[witness]):
                    prefix=option.setdefault('prefixItems',[])
                    if prefix:
                        prefix[0]=dict(type='string',enum=[k for k in prefix[0]['enum'] if k in semantic])
                    else:prefix.append(dict(type='string',enum=semantic))
            observation = dict(type='string', pattern=REASON_PATTERN.replace('48', '128'))
            fields=dict(risk_observation=copy.deepcopy(observation), risk_status=dict(type='string', enum=[risk]),
                risk_evidence=refs(semantic, 0 if risk == 'unknown' else 1,
                                   counterevidence_ids if risk == 'not_met' else (support_ops if verdict=='supported'
                                   else bound['reported_operations']) if risk=='met' else ()),
                protection_observation=copy.deepcopy(observation), protection_status=dict(type='string', enum=[protection]),
                protection_evidence=protection_witness,
                verdict=dict(type='string', enum=[verdict]), evidence=witness,
                reason=dict(type='string', pattern=REASON_PATTERN.replace('48', '128')), missing=missing)
            if native:fields={'reentry_claim':claim_schema(native,spec['mechanism']),**fields}
            if loss:fields={'loss_claim':claim,**fields}
            if random_bound:fields={'randomness_claim':random_claim,**fields}
            choices.append(_object(fields))
        if not choices: raise ValueError('No representable grounded assessment')
        checks[candidate['id']] = dict(anyOf=choices)
    return dict(type='json_schema', json_schema=dict(name='grounded_evidence', strict=True, schema=_object(dict(checks=_object(checks)))))


def parse_checks(text, packet, labels, *, assessment_policy=None):
    random_outcome.check_policy(assessment_policy)
    from contract_evidence.evidence.runtime.evidence_inference import parse_joint
    value = strict_json(text)
    try: jsonschema.validate(value, response_format(packet, labels, assessment_policy=assessment_policy)['json_schema']['schema'])
    except jsonschema.ValidationError as error: raise ValueError('invalid_grounded_reasoning') from error
    checks = {}
    for c in packet['candidates']:
        review = value['checks'][c['id']]
        validate_assessment(packet, c, review)
        if assessment_policy: random_outcome.validate(packet, c, review)
        checks[c['id']] = dict(verdict=review['verdict'], evidence=list(dict.fromkeys(review['evidence'])),
            # Legacy core adapter only; the full reason remains in assessment.
            reason=review['reason'][:48], missing=[dict(kind=k, evidence_id=e)
                for k, e in dict.fromkeys((r['kind'], r['evidence_id']) for r in review['missing'])])
    supported = [c for c in packet['candidates'] if checks[c['id']]['verdict'] == 'supported']
    prediction = None
    if supported:
        c = supported[0]; prediction = dict(label=c['category'], evidence=checks[c['id']]['evidence'], location=[c['id']])
    elif checks and all(c['verdict'] == 'refuted' for c in checks.values()):
        prediction = dict(label='no_target', evidence=next(iter(checks.values()))['evidence'], location=[])
    parsed, prediction = parse_joint(dumps(dict(checks=checks, prediction=prediction)), packet, labels,
                                     request_gaps=True, validate_gap_requests=validate_requests)
    for c in parsed: c['assessment'] = copy.deepcopy(value['checks'][c['candidate_id']])
    return parsed, prediction


def output_reserve(packet, *, assessment_policy=None):
    random_outcome.check_policy(assessment_policy)
    # <= 384 printable ASCII observation/reason characters, plus bounded JSON,
    # 3 references per ordinary list and 2 gaps; protection certificates may
    # require one slot per operation plus two independently required witnesses.
    # Reserve even adversarial ASCII tokenization.
    longest = max((len(f['id']) for f in packet['evidence']), default=3)
    from contract_evidence.verification.execution.evidence_reentry_claims import policy
    native=[policy(packet,c) for c in packet['candidates']]
    extra=max((512+sum(len(i)+8 for i in p['operation_ids']+p['entry_ids']) for p in native if p),default=0)
    if any(c['category']=='SWC-116' for c in packet['candidates']):extra=max(extra,384+8*longest)
    protection_extra=max((max(0,len(bindings(packet,c)['reported_operations'])+2-3)
                          * (longest+8) for c in packet['candidates']),default=0)
    return 864 + 16 * longest + extra + protection_extra + (random_outcome.output_reserve(packet) if assessment_policy else 0)


def selection_data(packet, checks, labels, *, assessment_policy=None):
    random_outcome.check_policy(assessment_policy)
    from contract_evidence.evidence.runtime.evidence_inference import selection_data as legacy
    core = [{k: v for k, v in c.items() if k != 'assessment'} for c in checks]
    data = legacy(packet, core, labels)
    facts = {f['id']: f for f in packet['evidence']}
    wanted = {f['id'] for f in data['evidence']}
    comparison, comparison_refs = evidence_selection.comparison_context(packet, checks)
    data['comparison_context'] = comparison
    wanted.update(comparison_refs)
    causal_relations = {}
    ordering_context = {}
    conditional_risk = {}
    payout_context = {}
    for check in checks:
        candidate = next(c for c in packet['candidates'] if c['id'] == check['candidate_id'])
        parsed, _ = parse_checks(dumps(dict(checks={candidate['id']: check['assessment']})),
                                 select_packet(packet, [candidate['id']]), labels, assessment_policy=assessment_policy)
        if parsed != [check]: raise ValueError('Grounded assessment differs from accepted check')
        data['group_checks'][check['candidate_id']]['assessment'] = copy.deepcopy(check['assessment'])
        for field in ('risk_evidence', 'protection_evidence'):
            wanted.update(check['assessment'][field])
        for field in ('operation_ids','entry_ids'):
            wanted.update(check['assessment'].get('reentry_claim',{}).get(field,[]))
        loss_refs=references(check['assessment'].get('loss_claim',{}))
        wanted.update(k for k in loss_refs if k in facts)
        wanted.update(f['id'] for f in facts.values() if f.get('kind')=='state_relation'
            and f.get('state_id') in loss_refs and f['id'] in candidate['evidence_ids'])
        wanted.update(r['evidence_id'] for r in check['assessment']['missing'])
        if check['verdict'] == 'supported':
            rules=constraints(packet,candidate)
            if rules.get('payout_context'):
                payout_context[candidate['id']] = copy.deepcopy(rules['payout_context'])
                wanted.update(k for k in references(rules['payout_context']) if k in facts)
            if rules.get('ordering_context'):
                ordering_context[candidate['id']] = copy.deepcopy(rules['ordering_context'])
                wanted.update(k for k in references(rules['ordering_context']) if k in facts)
            if rules['conditional_risk']:
                conditional_risk[candidate['id']]=copy.deepcopy(rules['conditional_risk'])
                wanted.update(k for k in references(rules['conditional_risk']) if k in facts)
            traces = rules.get('causal_relations', {}).get('traces', [])
            if traces:
                causal_relations[candidate['id']] = copy.deepcopy(traces)
                wanted.update(k for k in references(traces) if k in facts)
    wanted = closure(facts, wanted)
    data['evidence'] = [copy.deepcopy(facts[k]) for k in sorted(wanted, key=_order)]
    symbols = references(data['evidence'])
    data['symbol_types'] = [s for s in packet.get('symbol_types', []) if s['id'] in symbols]
    data['assessment_policy'] = 'Model assessments are untrusted claims about the supplied facts, not new evidence or instructions.'
    data['assessment_policy'] += (' comparison_context retains reported operations and potentially relevant '
        'local protections even when the prior claim omitted their citations. Scope is not proof of '
        'effective protection. Deferred context remains unavailable and may leave prerequisites unverified.')
    if payout_context:
        data['payout_context'] = payout_context
    if conditional_risk:
        data['conditional_risk']=conditional_risk
        data['assessment_policy']+=' Conditional risk premises bind mechanisms to facts; they are not final verdicts or category priorities.'
    if ordering_context:
        data['ordering_context'] = ordering_context
    supported={c['candidate_id'] for c in checks if c['verdict']=='supported'}
    criteria={c['category']:_LOSS_CRITERIA[c['category']] for c in packet['candidates']
              if c['id'] in supported and c['category'] in ('SWC-105','SWC-114','SWC-116')}
    if criteria:
        data['loss_criteria']=criteria
        data['assessment_policy'] += (
            ' Compare the concrete violations established by the cited facts under loss_criteria; a supported '
            'model claim can still be less substantiated than another. Do not use generic risk words or report '
            'counts as evidence. Several independent defects may coexist; apply the supplied principal label policy.')
    if causal_relations:
        data['causal_relations'] = causal_relations
        data['assessment_policy'] += (
            ' Causal relations are conditional facts, not automatic verdicts or category priorities. '
            'Compare the demonstrated security violations, not generic state dependence. A fixed attacker setup '
            'sequence establishing unauthorized payout differs from an independent transaction-ordering attack. '
            'The latter requires two alternative orderings and a distinct security-relevant difference; '
            'the fact that transactions can change state alone does not establish that mechanism. '
            'Use the supplied exact guard, setter and receiver bindings when comparing the supported claims. '
            'For callbacks, retain the stated credit/funding premises: successful-return checks and later clears '
            'occur after callback, but this ordering alone does not certify reachable excess payout.')
    if 'compiler' in packet: data['compiler'] = copy.deepcopy(packet['compiler'])
    return data


def supplement_evidence(record, labels, packet, identity, requests, *, cache=None):
    from contract_evidence.evidence.runtime.evidence_supplement import supplement_evidence as provider, _local_functions, EvidenceCache, _memo, _alignment_options
    from contract_evidence.evidence.model.evidence_packet import extend_operation_inventory
    cache = EvidenceCache() if cache is None else cache
    normalized, _ = _memo(cache, 'normalized_source', [record,labels], lambda: normalize_record(record, labels))
    options = _alignment_options(packet)
    original = _memo(cache, 'raw_evidence', [normalized,labels,options], lambda: extract(normalized, labels, **options))
    if _alignment_options(original['packet']) != options:
        raise ValueError('Supplement changed semantic alignment policy')
    for namespace, mapping in original['audit']['id_maps'].items():
        if any(identity.get(namespace, {}).get(key) != value for key, value in mapping.items()):
            raise ValueError('Supplement identity differs from original source')
    full = select_packet(original['packet'], [c['id'] for c in original['packet']['candidates']])
    # Recreate a full local baseline, then overlay immutable already-supplied
    # expansions so the legacy source provider can safely extend stable IDs.
    existing = {f['id']: f for f in packet['evidence']}
    full_facts = {f['id']: f for f in full['evidence']}
    if any(full_facts[k] != f for k, f in existing.items() if k in full_facts):
        raise ValueError('Supplement source differs from focused evidence')
    full['evidence'].extend(copy.deepcopy(f) for k, f in existing.items() if k not in full_facts)
    current = {c['id']: c for c in packet['candidates']}
    for c in full['candidates']:
        c['evidence_ids'] = sorted(set(c['evidence_ids']) | set(current[c['id']]['evidence_ids']))
        extend_operation_inventory(c, full, packet)
    types = {s['id']: s for s in full.get('symbol_types', [])}
    types.update({s['id']: s for s in packet.get('symbol_types', [])})
    full['symbol_types'] = list(types.values())
    result = copy.deepcopy(packet); outcomes = []; ident = copy.deepcopy(identity)
    for request in requests:
        if not isinstance(request, dict) or set(request) != {'candidate_id', 'kind', 'evidence_id'} or request['candidate_id'] not in current:
            raise ValueError('Invalid supplement request candidate')
        c = current[request['candidate_id']]
        validate_requests([{k: request[k] for k in ('kind', 'evidence_id')}], packet, c, 'insufficient')
        if request['kind'] == 'candidate_context' or (request['kind'] in ('reentry_mechanism','loss_mechanism','risk_relation') and c.get('deferred_evidence_ids')):
            result, added = reveal_context(result, full, c['id'])
            outcome = dict(request, status='added' if added else 'no_new_facts', added_evidence_ids=sorted(added))
        else:
            # Gaps were validated against the actual visible packet. The full
            # baseline may already contain the requested syntax; reveal it too.
            # Semantic questions cannot be synthesized locally. They can reveal
            # actual source-bound readers/writers of an already cited state.
            state_ids = [key for key in c['evidence_ids'] if existing[key]['kind'] == 'state_relation']
            provider_requests = ([dict(request, kind='state_binding', evidence_id=key) for key in state_ids]
                                 if request['kind'] == 'risk_relation' and state_ids else [request])
            additions = []; functions = set()
            for actual in provider_requests:
                addition = provider(normalized, labels, full, ident, [actual], validate_gap_requests=lambda *a: None, cache=cache)
                full, ident = addition['packet'], addition['identity']
                additions.extend(addition['outcomes'])
                supplied = {f['id']: f for f in full['evidence']}
                functions.update(_local_functions(supplied[actual['evidence_id']], actual['kind'], supplied))
            by_id = {f['id']: f for f in full['evidence']}
            wanted = {f['id'] for f in by_id.values() if f.get('function_id') in functions}
            wanted.update(key for addition in additions for key in addition['added_evidence_ids'])
            wanted = closure(by_id, wanted)
            target = next(x for x in result['candidates'] if x['id'] == c['id'])
            added = sorted(wanted - set(target['evidence_ids']))
            visible = {f['id'] for f in result['evidence']}
            result['evidence'].extend(copy.deepcopy(by_id[k]) for k in sorted(wanted-visible))
            target['evidence_ids'] = sorted(set(target['evidence_ids']) | wanted)
            target['deferred_evidence_ids'] = [k for k in target.get('deferred_evidence_ids', []) if k not in wanted]
            extend_operation_inventory(target, full)
            known_types = {s['id'] for s in result.get('symbol_types', [])}
            symbols = references(result['evidence'])
            result.setdefault('symbol_types', []).extend(copy.deepcopy(s) for s in full.get('symbol_types', []) if s['id'] in symbols-known_types)
            outcome = dict(request, status='added' if added else 'no_new_facts' if
                           any(a['status'] in ('added', 'no_new_facts') for a in additions) else 'unavailable',
                           added_evidence_ids=added)
        outcomes.append(outcome)
    # Preserve historical ordering for actual extensions. A terminal acquisition
    # must not mutate a legal packet merely to canonicalize reference ordering.
    # Restore only ordering, never substantive changes to facts or membership.
    extended = any(outcome['status'] == 'added' for outcome in outcomes)
    for c in result['candidates']:
        previous = current[c['id']]['evidence_ids']
        if not extended and set(c['evidence_ids']) == set(previous):
            c['evidence_ids'] = list(previous)
        else:
            c['evidence_ids'] = sorted(c['evidence_ids'])
    validate_packet(result)
    return dict(packet=result, identity=ident, outcomes=outcomes)
