"""Protocol6: local fact reading, risk/protection review, decisive-gap validation.

Inspired by ELSA Appendix Fig.1's staged separation. Only validated typed facts
enter this protocol; no Solidity source or model-generated prior becomes fact.
"""
import copy
import jsonschema

from contract_evidence.common.schema import strict_json,dumps
from contract_evidence.evidence.model.evidence_packet import validate_packet
from contract_evidence.evidence.model.evidence_groups import render as render_evidence,encode_envelope
from contract_evidence.evidence.runtime.evidence_supplement import gap_options as legacy_gaps
from contract_evidence.evidence.protocol.evidence_steps import _array

_QUESTIONS={
 'SWC-104': ('Assume the reported low-level call has executed and returned FALSE.',
   'Does this caller handle that failure? A discarded success flag with no caller failure handling continues. '
   'The external callee implementation and actual success are irrelevant under this assumption. '
   'risk_observation identifies the actual low-level failure channel, not whether a guard protects it. '
   'A returned bool being assigned does not remove that risk trigger. In protection_observation substitute '
   'FALSE into the assigned symbol, apply intervening writes, evaluate guard polarity and branch conditions, '
   'then state whether execution aborts or continues. require(FALSE) aborts; require(TRUE) passes. '
   'Only checking that same failure or an actual failure path handles it. A check of an unrelated flag does not. '
   'Inspect helper return expressions; helper arguments are not helper returns. An unresolved decisive '
   'predicate leaves protection unknown, not blocking or absent.'),
 'SWC-107': ('Assume a callback during the reported external interaction.',
   'Can recursive entry reach harmful inconsistent state? Inspect supplied state updates, callback-time state, '
   'actual applied modifier continuations and locks on the same symbol. A post-call update cannot run before '
   'that callback. Absence of a lock is not itself a missing fact or proof of harmful reentry.'),
 'SWC-105': ('Assume a caller without withdrawal authority attempts the reported value exit.',
   'Does an actual authorization condition prevent that exit? An unresolved applied modifier is a real unknown. '
   'An applied modifier with no resolved target is still applied; its body is unavailable, not absent. '
   'In protection_observation follow its continuation and evaluate the actual authorization check for the '
   'unauthorized caller, or identify the unresolved modifier. '
   'An absent reentry lock does not answer authorization.'),
 'SWC-101': ('Assume operands whose mathematical result is outside the actual integer type range.',
   'Do actual operand checks, reached library checks or verified compiler behavior stop the risk? '
   'In risk_observation state the out-of-range operand condition; in protection_observation evaluate the actual '
   'comparison under those operands. For unsigned x-y, x<y is the risk: require(x>=y) then aborts. '
   'For addition, bounds on BOTH operands can keep their sum within the type. '
   'Old wrapping arithmetic is not protection. Read actual supplied body operations before requesting them again.'),
 'SWC-114': ('Consider two relevant transactions in opposite orders.',
   'Do the orders change a security-relevant outcome under the supplied dependencies and constraints?'),
 'SWC-116': ('Vary the supplied timestamp within the relevant execution scenario.',
   'Does timestamp influence a security-relevant decision or value? Merely reading time does not establish harm.'),
 'SWC-120': ('Assume an adversary can predict or influence the supplied randomness input.',
   'Does that input control a security-relevant random outcome? Inspect its actual use, not just its presence.'),
 'SWC-128': ('Consider attacker-influenced growth in work performed by the reported operation.',
   'Can required work exceed the block gas limit? Inspect actual loop bounds, state growth and exit conditions.'),
 'SWC-113': ('Consider a recipient or external operation that rejects a required payment.',
   'Does its failure prevent progress or payments owed to other users? Bind the rejecting call to '
   'the enclosing loop or mandatory state transition. An ignored failure is a different mechanism; '
   'a failed optional individual withdrawal alone does not establish denial of service to others.'),
 'SWC-109': ('Consider an uninitialized local reference to persistent storage.',
   'Identify the local reference, its storage rather than memory binding, its initialization and '
   'the subsequent write through it. Bind any overwritten persistent slot to that reference. '
   'An arithmetic overflow elsewhere or a default-initialized ordinary state variable does not '
   'establish this category. If storage/reference binding is absent, request that decisive fact.'),
 'SWC-115': ('Consider authorization that relies on a victim transaction origin through an intermediary.',
   'Bind the sensitive action to an actual transaction_origin authorization condition and show how '
   'an intermediary caller satisfies it without the victim authorizing that action. A message_sender '
   'check is not a transaction_origin check. transaction_origin==message_sender commonly excludes '
   'intermediaries and does not alone establish origin-based impersonation. An origin read or '
   'constructor assignment alone is not a demonstrated authorization bypass.'),
 'SWC-124': ('Consider an attacker-influenced effective storage slot outside its intended object.',
   'Bind the write to attacker control of a storage reference, array length or index and the '
   'overwritten persistent target. Ordinary bounded array.push or a permitted mapping entry '
   'does not alone establish arbitrary storage corruption. Check bounds, aliasing and rollback; '
   'an unrelated arithmetic operation is not evidence of this mechanism.'),
 'SWC-118': ('Consider an intended initializer that remains an ordinary externally callable function.',
   'Use actual function kind and authority-changing writes to identify repeated unauthorized '
   'initialization. Public visibility alone does not prove constructor intent. Preserve missing '
   'initializer identity or binding as a decisive unknown rather than guessing from other operations.'),
 'SWC-100': ('Consider an unintentionally externally callable security-sensitive function.',
   'Identify the unauthorized state transition enabled by the actual visibility and applied '
   'guards. Public entry alone is not a defect: bind caller rights, sensitive effects and the '
   'missing restriction to the retained hypothesis.'),
 'short_address': ('Consider malformed ABI arguments shorter than the required address and value encoding.',
   'Inspect externally callable argument decoding, actual compiler behavior, calldata-length checks '
   'and the transfer amount affected by padding. Normal address parameters or token arithmetic '
   'alone do not establish a short-address defect. Preserve unknown when decoding behavior is absent.'),
 'benchmark_other': ('Check only the specific retained benchmark hypothesis against its facts.',
   'For storage initialization inspect binding and initialization; for short addresses inspect argument decoding, '
   'length validation and compiler facts. A broad category name cannot establish either defect.'),
}
_COMMON=(
 'Verify each retained analyzer hypothesis using the supplied facts. Reports are hypotheses, not proof. '
 'The reading cards are deterministic descriptions of the same typed evidence; they are not verdicts. '
 'Use three stages: read the listed operations/guards/state updates; evaluate the risk trigger and actual '
 'protection separately; verify that any requested unknown would change this candidate judgment. '
 'Before each status, write its observation using supplied IDs and actual computed conditions/effects. '
 'risk_observation states the risk facts; protection_observation evaluates the relevant protection under the '
 'trigger, including false checks, modifier bodies and helper return values. These bounded observations '
 'are model assessments, not additional evidence. Use printable ASCII, 1-48 characters each. '
 'risk_status=met means the category-specific risk condition is present under its stated trigger; not_met '
 'requires concrete contrary evidence. protection_status=blocks requires an applicable effective protection; '
 'does_not_block means the actual protection fails under the trigger; not_applicable means no protection applies '
 'or risk is not established. Lack of protection is not evidence missing. '
 'met plus blocks is refuted; met plus does_not_block/not_applicable is supported; not_met is refuted. '
 'Unknown requires a listed decisive gap and whether it affects risk or protection. Do not request facts already '
 'represented. A missing unrelated dependency does not make the local question unknown. '
 'Unknown external outcomes, unknown bindings, omitted syntax and infeasible paths are different concepts. '
 'compiler_semantics and type_semantics denote unavailable arithmetic behavior or operand types, not '
 'missing syntax. Their local providers cannot resolve them; keep a decisive unknown explicit. '
 'Source order does not prove dominance; lexical bindings and ambiguous aliases remain uncertain. '
 'Read complete guards, including branch polarity, applied modifiers, helper returns and intervening writes. '
 'Do not invent guards or treat a helper argument as its returned value. Review inventories list supplied facts, '
 'not proven applicability. Each resolved risk/protection assessment cites its own supporting IDs. '
 'State a concise factual finding, not instructions to yourself. Return the schema object only. '
 'On protocol_feedback reconsider the facts and all assessments; no earlier conclusion is binding. '
 'No source or unrestricted prior model text is available. No-target covers retained candidates only. '
)


def instruction(packet):
    categories=sorted({c['category'] for c in packet['candidates']})
    return _COMMON+' '.join(category+': '+_QUESTIONS.get(category,(
        'Apply the supplied category definition to the retained candidate.',
        'Inspect concrete risk conditions, applicable protections and decisive missing relationships.'))[1]
        for category in categories)


def _facts(packet,candidate):
    own=set(candidate['evidence_ids'])
    return [f for f in packet['evidence'] if f['id'] in own]


def _unknown_expression(value):
    if isinstance(value,dict):
        return value.get('kind') in {'unknown_expression','lexical_features'} or any(_unknown_expression(x) for x in value.values())
    return isinstance(value,list) and any(_unknown_expression(x) for x in value)


def _numeric_types_present(expr,types):
    """Conservative availability check, not type inference or a safety proof."""
    if not isinstance(expr,dict):return False
    kind=expr.get('kind')
    if kind=='literal':return type(expr.get('value')) is int
    if kind=='symbol':
        observed=types.get(expr['id'],{})
        return (observed.get('type_family') in ('signed_integer','unsigned_integer')
                and type(observed.get('bits')) is int)
    if kind in ('binary','assignment'):
        return bool(expr.get('operands')) and all(_numeric_types_present(x,types) for x in expr['operands'])
    if kind=='unary':return _numeric_types_present(expr.get('operand'),types)
    # Array/mapping element types, return types and conversions are not fully
    # represented by the existing shared symbol table. Never invent them.
    return False


def gap_options(packet,candidate):
    """Remove demonstrably non-decisive requests, never infer a verdict."""
    facts=_facts(packet,candidate);by_id={f['id']:f for f in facts}
    risks=[by_id[oid] for f in facts if f['kind']=='report' for oid in f.get('operation_ids',[]) if oid in by_id]
    risk_sites={(f.get('function_id'),f.get('order')) for f in risks if f.get('operation')=='external_call'}
    control_gap=any(f.get('missing_kind')=='unresolved_control_flow' for f in facts)
    omitted=packet.get('coverage',{}).get('omitted_context_operation_count',0)>0
    inventory=candidate.get('operation_inventory')
    if inventory is not None:
        from contract_evidence.evidence.runtime.evidence_supplement import _local_functions
        missing_functions={row['function_id'] for row in inventory
            if row['indexed_operation_count'] > sum(f.get('kind')=='operation'
                and f.get('function_id')==row['function_id'] for f in facts)}
        unresolved_functions=set()
        for gap in facts:
            if gap.get('missing_kind')=='unresolved_control_flow':
                unresolved_functions.update(_local_functions(gap,'dependency_source',by_id))
    options=[]
    for option in legacy_gaps(packet,candidate):
        fact=by_id[option['evidence_id']];kind=option['kind']
        if kind=='source_location' and fact.get('alignment')=='aligned' and fact.get('operation_ids'):
            continue
        if kind=='expression_structure':
            expressions=[fact[k] for k in ('expression','condition','conditional_effects') if k in fact]
            if not expressions or not _unknown_expression(expressions):continue
        if kind=='control_flow':
            if inventory is None:
                if not control_gap and not omitted:continue
            elif not _local_functions(fact,kind,by_id) & (missing_functions | unresolved_functions):
                continue
        if (kind=='call_target' and candidate['category']=='SWC-104'
                and (fact.get('function_id'),fact.get('order')) in risk_sites
                and fact.get('external_boundary',{}).get('failure_reporting')=='success_flag'):
            continue
        options.append(option)
    types={row['id']:row for row in packet.get('symbol_types',[])}
    for fact in facts:
        if fact.get('operation')!='arithmetic':continue
        if packet.get('compiler',{}).get('status')=='unknown' or not packet.get('compiler',{}).get('version'):
            options.append(dict(kind='compiler_semantics',evidence_id=fact['id']))
        if not _numeric_types_present(fact.get('expression'),types):
            options.append(dict(kind='type_semantics',evidence_id=fact['id']))
    return options


def validate_requests(requests,packet,candidate,verdict):
    from contract_evidence.evidence.runtime.evidence_supplement import validate_requests as validate
    return validate(requests,packet,candidate,verdict,option_provider=gap_options)


def supplement_evidence(record,labels,packet,identity,requests):
    from contract_evidence.evidence.runtime.evidence_supplement import supplement_evidence as supplement
    return supplement(record,labels,packet,identity,requests,validate_gap_requests=validate_requests)


def _expr(value,depth=0):
    """A bounded reading aid. The original full typed expression stays in input."""
    if not isinstance(value,dict) or depth>12:return 'expression available in typed evidence'
    kind=value.get('kind');sub=lambda x:_expr(x,depth+1)
    if kind=='symbol':return value['id']
    if kind=='builtin':return value['role']
    if kind=='literal':
        return str(value['value']).lower() if type(value.get('value')) in (bool,int) else value.get('literal_kind','literal')
    if kind in ('binary','assignment'):return '('+(' '+value['operator']+' ').join(sub(x) for x in value.get('operands',[]))+')'
    if kind=='unary':return value.get('operator','')+'('+sub(value.get('operand'))+')'
    if kind=='index':return sub(value.get('base'))+'['+sub(value.get('index'))+']'
    if kind=='member':return sub(value.get('base'))+'.'+value.get('role',value.get('member_id','member'))
    if kind in ('call','type_conversion'):return sub(value.get('callee'))+'('+', '.join(sub(x) for x in value.get('arguments',[]))+')'
    if kind=='conditional':return 'conditional expression; inspect typed branches'
    if kind=='tuple':return 'tuple expression; inspect typed elements'
    return 'unresolved expression structure'


def _reading(fact):
    kind=fact['kind'];text=kind
    if kind=='operation':
        text=fact['operation']+' in '+fact['function_id']+', source order '+str(fact['order'])+': '+_expr(fact.get('expression'))
        if 'result_binding' in fact:text+='; success result '+fact['result_binding']['status']+' '+','.join(fact['result_binding'].get('symbol_ids',[]))
        for relation in fact.get('operation_relations',[]):
            text+='; '+relation['source_order']+' '+relation['operation_id']+' in source order only'
    elif kind=='guard':
        text=fact['guard_kind']+' in '+fact['function_id']+', source order '+str(fact['order'])
        if 'condition' in fact:text+=' tests '+_expr(fact['condition'])
        if fact.get('alternatives'):text+='; applied targets '+','.join(a['target_function_id'] for a in fact['alternatives'])
        if fact.get('condition_dependency_ids'):text+='; condition depends on calls '+','.join(fact['condition_dependency_ids'])
    elif kind=='control_transfer':text=fact['effect']+' in '+fact['function_id']+': '+_expr(fact.get('expression'))
    elif kind=='call_relation':
        text='call target binding '+fact.get('resolution','unknown')+'; targets '+','.join(fact.get('target_function_ids',[]))
        if fact.get('external_boundary'):text+='; external outcome '+fact['external_boundary'].get('outcome','unknown')+' is separate from caller failure handling'
        for alternative in fact.get('alternatives',[]):
            if alternative.get('return_ids'):text+='; target returns recorded at '+','.join(alternative['return_ids'])
    elif kind=='missing_fact':text=fact['missing_kind']+' related to '+','.join(fact.get('related_ids',[]))
    elif kind=='state_relation':
        text='state '+fact['state_id']+'; relation '+fact.get('status','unknown')+'; readers '+','.join(x['function_id'] for x in fact.get('readers',[]))+'; writers '+','.join(x['function_id'] for x in fact.get('writers',[]))
    elif kind=='library_summary':text='conditional library summary for '+fact['function_id']+'; check IDs '+','.join(fact.get('check_ids',[]))
    if fact.get('control_path'):text+='; branch scope '+','.join(x['guard_id']+':'+x['branch'] for x in fact['control_path'])
    return text[:768]+(' [reading shortened; complete typed fact retained]' if len(text)>768 else '')


def inventories(packet,candidate):
    facts=_facts(packet,candidate);own={f['id'] for f in facts}
    return dict(reviewed_operations=sorted({oid for f in facts if f['kind']=='report' for oid in f.get('operation_ids',[]) if oid in own}),
        reviewed_guards=sorted(f['id'] for f in facts if f['kind']=='guard'),
        reviewed_state_writes=sorted(f['id'] for f in facts if f.get('operation')=='state_write'))


def render(packet,labels,instruction,feedback=None,*,execution_order=False):
    validate_packet(packet)
    messages=render_evidence(packet,labels,instruction,feedback,execution_order=execution_order)
    data=strict_json(messages[1]['content'])
    data['fact_reading']={f['id']:_reading(f) for f in packet['evidence'] if f['kind'] not in ('report','function')}
    data['reasoning_cards']=[dict(candidate_id=c['id'],category=c['category'],
        trigger=_QUESTIONS.get(c['category'],('Apply the supplied category definition.',''))[0],
        review=inventories(packet,c),decisive_gap_options=gap_options(packet,c)) for c in packet['candidates']]
    messages[1]['content']=encode_envelope(data,readable=execution_order)
    return messages


def response_format(packet,labels):
    from contract_evidence.evidence.runtime.evidence_inference import _object,_references,REASON_PATTERN
    checks={}
    for candidate in packet['candidates']:
        facts=_facts(packet,candidate);own=candidate['evidence_ids']
        semantic=[f['id'] for f in facts if f['kind'] in ('operation','call_relation','state_relation','library_summary')]
        concrete=[f['id'] for f in facts if f['kind'] not in ('report','missing_fact','function')]
        options=gap_options(packet,candidate);inventory={k:_array(v,complete=True) for k,v in inventories(packet,candidate).items()}
        def refs(ids,minimum=0):
            result=_references(ids);result['minItems']=minimum
            if not ids:result['items']=False
            return result
        choices=[]
        states=[('met',['does_not_block'],'supported',None),('met',['not_applicable'],'supported',None),
                ('not_met',['not_applicable'],'refuted',None),('met',['blocks'],'refuted',None)] if semantic else []
        if options:
            states.append(('unknown',['not_applicable'],'insufficient','risk'))
            if semantic:states.append(('met',['unknown'],'insufficient','protection'))
        for risk,protection,verdict,affects in states:
            missing=dict(type='array',maxItems=0,items=False)
            if affects:
                missing=dict(type='array',minItems=1,maxItems=2,items=dict(anyOf=[_object({
                    **{k:dict(type='string',enum=[v]) for k,v in option.items()},'affects':dict(type='string',enum=[affects])}) for option in options]))
            witness=refs(own,0 if affects else 1)
            if not affects:witness['prefixItems']=[dict(type='string',enum=semantic)]
            observation=dict(type='string',pattern=REASON_PATTERN)
            choices.append(_object(dict(**copy.deepcopy(inventory),risk_observation=copy.deepcopy(observation),risk_status=dict(type='string',enum=[risk]),
                risk_evidence=refs(semantic,0 if risk=='unknown' else 1),protection_observation=copy.deepcopy(observation),protection_status=dict(type='string',enum=protection),
                protection_evidence=refs(concrete,1 if protection in (['blocks'],['does_not_block']) else 0),
                verdict=dict(type='string',enum=[verdict]),evidence=witness,
                reason=dict(type='string',pattern=REASON_PATTERN),missing=missing)))
        if not choices:raise ValueError('No representable candidate assessment')
        checks[candidate['id']]=dict(anyOf=choices)
    return dict(type='json_schema',json_schema=dict(name='staged_evidence',strict=True,schema=_object(dict(checks=_object(checks)))))


def parse_checks(text,packet,labels):
    from contract_evidence.evidence.runtime.evidence_inference import parse_joint
    value=strict_json(text)
    try:jsonschema.validate(value,response_format(packet,labels)['json_schema']['schema'])
    except jsonschema.ValidationError as error:raise ValueError('invalid_staged_reasoning') from error
    checks={}
    for cid,review in value['checks'].items():
        checks[cid]=dict(verdict=review['verdict'],evidence=list(dict.fromkeys(review['evidence'])),reason=review['reason'],
            missing=[dict(kind=kind,evidence_id=eid) for kind,eid in dict.fromkeys((r['kind'],r['evidence_id']) for r in review['missing'])])
    supported=[cid for cid,c in checks.items() if c['verdict']=='supported'];prediction=None
    if supported:
        cid=supported[0];category=next(c['category'] for c in packet['candidates'] if c['id']==cid)
        prediction=dict(label=category,evidence=checks[cid]['evidence'],location=[cid])
    elif checks and all(c['verdict']=='refuted' for c in checks.values()):
        prediction=dict(label='no_target',evidence=next(iter(checks.values()))['evidence'],location=[])
    return parse_joint(dumps(dict(checks=checks,prediction=prediction)),packet,labels,
        request_gaps=True,validate_gap_requests=validate_requests)


def output_reserve(packet):
    return 640+max((sum(len(key)+3 for ids in inventories(packet,c).values() for key in ids) for c in packet['candidates']),default=0)
