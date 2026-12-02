"""Common execution-step vocabulary and assembly; versions supply their policies."""
import copy

_COMMON = (
    'Read the supplied structured evidence as program facts. Tool reports are hypotheses, not conclusions. '
    'For each candidate record the requested execution relationships before judging its effect and verdict. '
    'Use only supplied facts; no source is available. Shared sets preserve candidate scope. '
    'Do not assume applicability from a guard name or discard a guard merely because applicability is not_proven: '
    'inspect actual binding, condition polarity, execution scope, path and intervening writes. '
)
_RULES = {
    'SWC-104': (
        'For SWC-104, identify assigned returned_symbols, subsequent result_checks referring to those same symbols, '
        'and intervening_writes. This is a counterfactual execution question: ASSUME the external call returns FALSE, '
        'then trace the caller. false_return_effect=revert means a matching guard aborts; continue means failure '
        'can pass without being handled; unknown means a decisive relation is missing. If no such guard exists, '
        'result_checks is empty. A result discarded with no caller failure handling continues normally. '
        'The callee implementation and actual runtime outcome are not needed to reason under this assumed FALSE return. '
        'Do not request call_target merely to learn whether the call can fail. A subsequent check of an unchanged '
        'result is appropriate: it need not precede evaluation of that result. Verify condition polarity and writes. '
        'revert corresponds to refuted; continue to supported; unknown to insufficient. '
    ),
    'SWC-107': (
        'For SWC-107 record applied_modifiers, entry_checks and relevant state_writes. Assume an adversarial callback '
        'while the external interaction is in progress. Follow the actual applied modifier, including the continuation '
        'at its placeholder: a lock checked unset then set before the continuation rejects recursive entry on that '
        'same state symbol. A write after the interaction cannot prevent that callback. recursive_entry_effect is '
        'blocked if the reported harmful reentry is prevented, exposed_state if recursive entry can access the '
        'inconsistent relevant state, unknown if a decisive binding/path/effect is unavailable. blocked means refuted, '
        'exposed_state means supported, unknown means insufficient. A successful-call check is not a reentry lock. '
    ),
    'SWC-105': (
        'For SWC-105 first record ALL applied_modifiers, including unresolved or ambiguous applications, '
        'then record authorization_checks whose actual conditions are available. Applied means attached to '
        'the function, not successfully resolved. An empty alternative list means its behavior is unknown, '
        'not that execution skips it. Do not assume an unknown modifier allows the continuation. '
        'Assume an unauthorized caller attempts '
        'the value exit. unauthorized_withdrawal_effect is blocked if an applicable authorization check rejects '
        'that caller, value_exit if that caller can reach the withdrawal, unknown if decisive authorization is '
        'unresolved. An unresolved applied modifier leaves authorization unknown; its name is not protection. '
        'blocked means refuted, value_exit means supported, unknown means insufficient. '
    ),
    'SWC-101': (
        'For SWC-101 first list ALL supplied arithmetic_operations and library_summaries, then the actual '
        'operand_checks: list the supplied guard conditions to review, then determine their applicability; '
        'their mere presence does not establish protection. Trace actual '
        'operand identity, parameter bindings, types and compiler behavior. Assume operands that would cause '
        'out-of-range arithmetic, then check whether actual constraints prevent reaching it or revert. '
        'risk_path_outcome records what the execution does with the risk operands: aborts, returns_wrapped_value, '
        'or unknown; these mean refuted, supported, or insufficient. '
        'A library name alone or caller obligation is not a checked precondition. If the decisive body is omitted, '
        'request its bound library_body; newly supplied typed operations satisfy that omission. '
        'Evaluate the recorded check with the assumed violating operands before evaluating the arithmetic. '
        'conditional_not_verified is a summary status, not proof that supplied operations are missing. '
        'A generic unspecified_caller_assumptions placeholder does not erase an actual enforced check. '
        'When operations for the bound library function are present, inspect them rather than requesting '
        'the same library_body again. For unsigned subtraction, assume the left operand is smaller than '
        'the right operand and evaluate the actual comparison guard on those same symbols. A false '
        'require condition aborts before the subtraction, independent of who supplied the operands. '
    ),
}
_TAIL = (
    'For other categories judge the actual risk conditions and protections against the supplied category definition. '
    'Refuted requires concrete contradictory facts or effective protection; supported requires the risk to survive '
    'the protections; decisive unknowns require insufficient. Return checks only, without a final prediction. '
    'Each check includes verdict, evidence (up to3 own IDs; semantic ID first for resolved checks), reason '
    '(printable ASCII,1-48 characters,no double quotes or backslashes), missing. missing=[] when resolved; '
    'insufficient requires1-2 decisive kind/evidence_id pairs from the schema. Request only gaps that could '
    'change the execution effect under the assumed trigger, not every unknown fact. Never request source text. '
    'When protocol_feedback appears, reconsider all checks; do not copy earlier model text. '
    'Output compact JSON. These are candidate-scoped decisions, not a claim of whole-program safety.'
)
_ARITHMETIC_STEPS = (
    ' Before risk_path_outcome, write two short observations using the supplied IDs: risk_condition describes '
    'when the mathematical result lies outside the operand type range; guard_effect evaluates the actual '
    'condition under that risk condition and states what a failed check does. Then risk_path_outcome follows '
    'that execution: aborts when the violating operands cause a guard or checked arithmetic to revert; '
    'returns_wrapped_value when they can produce wrapped arithmetic; unknown when the decisive execution '
    'relationship is missing. Unsigned subtraction underflow is exactly the mathematical result becoming '
    'negative; wrapping modulo 2^bits is the unsafe outcome on old unchecked arithmetic, not a protection. '
    'Each observation is printable ASCII,1-48 characters, no double quotes or backslashes. '
    'These are your analysis, not new program facts.'
)
_CALL_STEPS = (
    ' Before false_return_effect, write false_return_trace: substitute FALSE into the actual returned symbol, '
    'apply intervening writes, evaluate the exact guard expression including negation and branch conditions, '
    'then state whether require/revert is reached and aborts. Merely mentioning the returned symbol is not '
    'sufficient: a condition that evaluates TRUE passes require. Consider whether any supplied path permits '
    'failed-call execution to continue. Unknown helper semantics remain unknown. The trace is your analysis, '
    'not a new fact, and is printable ASCII,1-48 characters,no double quotes or backslashes. '
    'Record computed values and outcomes, not instructions to yourself.'
)
_CONDITION_CALL_STEPS = (
    ' condition_dependency_ids identifies calls evaluated to obtain a guard condition. '
    'Record these condition_calls before tracing the guard. Passing the returned '
    'flag as an argument to a helper does not mean that helper returns the same flag. Inspect the actual '
    'helper binding and return behavior; an unresolved decisive helper leaves the condition unknown. '
    'The assumed FALSE external return does not determine an unknown helper result.'
)
_EFFECTS = {
    'SWC-104': ('false_return_effect',('revert','continue','unknown')),
    'SWC-107': ('recursive_entry_effect',('blocked','exposed_state','unknown')),
    'SWC-105': ('unauthorized_withdrawal_effect',('blocked','value_exit','unknown')),
    'SWC-101': ('risk_path_outcome',('aborts','returns_wrapped_value','unknown')),
}


def instruction(packet, observations, *, common, rules, tail, arithmetic_steps, call_steps, condition_call_steps):
    categories={c['category'] for c in packet['candidates']}
    return (common+''.join(rule for category,rule in rules.items() if category in categories)+tail+
            (arithmetic_steps if 'SWC-101' in categories else '')+
            (call_steps if 'SWC-104' in categories else '')+
            (condition_call_steps if any(c['category']=='SWC-104' and 'condition_calls' in observations(packet,c)
                                         for c in packet['candidates']) else ''))


def array_schema(ids, *, complete=False, prefix_items=False):
    result=dict(type='array',items=dict(type='string',enum=sorted(ids)) if ids else False,
                minItems=len(ids) if complete else 0,maxItems=len(ids) if complete else min(3,len(ids)))
    if prefix_items and complete and ids:
        # xgrammar enforces prefixItems; uniqueItems alone is not sufficient at
        # this transport boundary. Every required ID occurs exactly once.
        result['prefixItems']=[dict(type='string',enum=[key]) for key in sorted(ids)]
    return result


def observations(packet, candidate, array):
    facts=[f for f in packet['evidence'] if f['id'] in candidate['evidence_ids']]
    guards={f['id'] for f in facts if f['kind']=='guard'}
    modifiers={f['id'] for f in facts if f.get('guard_kind')=='modifier_application'}
    writes={f['id'] for f in facts if f.get('operation') in ('write','state_write')}
    category=candidate['category']
    if category=='SWC-104':
        # Bound trace vocabulary comes from existing relations, not new safety rules.
        symbols={v for f in facts for v in f.get('result_binding',{}).get('symbol_ids',[])}
        between={v for f in facts for r in f.get('operation_relations',[]) for v in r.get('intervening_write_ids',[])}
        observations=dict(returned_symbols=array(symbols),result_checks=array(guards),intervening_writes=array(writes & between))
        calls={key for f in facts for key in f.get('condition_dependency_ids',[])} & {f['id'] for f in facts if f['kind']=='call_relation'}
        if calls:observations['condition_calls']=array(calls,complete=True)
        return observations
    if category=='SWC-107':return dict(applied_modifiers=array(modifiers,complete=True),entry_checks=array(guards),state_writes=array(writes))
    if category=='SWC-105':return dict(applied_modifiers=array(modifiers,complete=True),authorization_checks=array(guards))
    if category=='SWC-101':return dict(arithmetic_operations=array({f['id'] for f in facts if f.get('operation')=='arithmetic'},complete=True),
        operand_checks=array(guards,complete=True),library_summaries=array({f['id'] for f in facts if f['kind']=='library_summary'},complete=True))
    return {}


def output_reserve(packet, observations):
    """Add a conservative character bound for required trace IDs beyond three."""
    extra=0
    for candidate in packet['candidates']:
        cost=0
        for field in observations(packet,candidate).values():
            if field['minItems']>3:
                sizes=sorted((len(key)+3 for key in field['items']['enum']),reverse=True)
                cost+=sum(sizes[3:])
        extra=max(extra,cost)
    base=max(({'SWC-101':352,'SWC-104':288}.get(c['category'],224) for c in packet['candidates']),default=224)
    return base+extra


def response_format(packet, labels, *, legacy, object_schema, observations, effects, copy_api=copy):
    schema=legacy(packet,labels,request_gaps=True)
    top=schema['json_schema']['schema'];top['properties'].pop('prediction');top['required']=['checks']
    for candidate in packet['candidates']:
        category=candidate['category']
        if category not in effects:continue
        original=top['properties']['checks']['properties'][candidate['id']]
        branches=original.get('anyOf',[original]);field,choices_effects=effects[category];choices=[]
        for effect,verdict in zip(choices_effects,('refuted','supported','insufficient')):
            base=next((b for b in branches if verdict in b['properties']['verdict']['enum']),None)
            if base is None:continue
            props=copy_api.deepcopy(base['properties']);props['verdict']['enum']=[verdict]
            fields=observations(packet,candidate)
            if category=='SWC-101':
                fields.update({key:copy_api.deepcopy(props['reason']) for key in ('risk_condition','guard_effect')})
            if category=='SWC-104':fields['false_return_trace']=copy_api.deepcopy(props['reason'])
            props=dict(**fields,**{field:dict(type='string',enum=[effect])},**props)
            choices.append(object_schema(props))
        top['properties']['checks']['properties'][candidate['id']]={'anyOf':choices}
    schema['json_schema']['name']='execution_evidence'
    return schema


def parse_result(value, packet, labels, *, parse_joint, dumps):
    """Project validated version observations into the existing joint parser."""
    for check in value['checks'].values():
        # Identical gap requests denote one missing relationship in both versions.
        check['missing'] = list({(r['kind'], r['evidence_id']): r for r in check['missing']}.values())
    checks={cid:{k:c[k] for k in ('verdict','evidence','reason','missing')} for cid,c in value['checks'].items()}
    # A provisional principal permits reuse of the existing strict parser only.
    # The engine must select among multiple supported checks after ALL groups.
    supported=[cid for cid,c in checks.items() if c['verdict']=='supported'];prediction=None
    if supported:
        cid=supported[0];category=next(c['category'] for c in packet['candidates'] if c['id']==cid)
        prediction=dict(label=category,evidence=checks[cid]['evidence'],location=[cid])
    elif checks and all(c['verdict']=='refuted' for c in checks.values()):
        prediction=dict(label='no_target',evidence=next(iter(checks.values()))['evidence'],location=[])
    return parse_joint(dumps(dict(checks=checks,prediction=prediction)),packet,labels,request_gaps=True)
