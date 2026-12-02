"""Evaluate a narrow, fully supplied setter/comparison/payout sequence.

This proves the equality for the same caller after the ordinary setter, not
deployment funding or a whole-program exploit. All other shapes stay unknown.
"""


def retain_certificates(packet):
    """Expose whole-body metadata only for the comparison it actually proves.

    Compute eligibility before pruning, on each candidate's own facts. Keeping
    unrelated function shapes changes other model inputs without adding a proof.
    """
    from contract_evidence.verification.core.evidence_causality import causal_constraints
    from contract_evidence.verification.core.evidence_semantics import result_guard_proofs,native_guard_counterexamples,arithmetic_state_dependencies,state_guard_proofs,state_guard_counterexamples
    from contract_evidence.verification.core.evidence_grounding import bindings
    from contract_evidence.verification.execution.evidence_result_guards import result_guard_constraints
    from contract_evidence.verification.arithmetic.evidence_postconditions import arithmetic_postconditions
    from contract_evidence.verification.effects.evidence_value_flow import current_call_value_counterevidence
    from contract_evidence.verification.arithmetic.evidence_arithmetic_effects import addition_effect_witnesses
    from contract_evidence.verification.effects.evidence_storage_counterevidence import local_reference_counterevidence, _write_root
    facts={f['id']:f for f in packet['evidence']};wanted=set();path_entries=set();guard_entries=set()
    value_entries=set();reference_entries=set()
    types={s['id']:s for s in packet.get('symbol_types',[])}
    for candidate in packet['candidates']:
        # Evaluate each bounded helper while whole-body compiler observations
        # are still available. These helpers import bindings only and never
        # invoke retention or the high-level grounding constraint assembly.
        result_guards=result_guard_constraints(packet,candidate)
        value_entries.update(facts[oid]['function_id'] for oid in current_call_value_counterevidence(packet,candidate))
        own={key:facts[key] for key in candidate['evidence_ids'] if key in facts}
        for oid in local_reference_counterevidence(packet,candidate,own,bindings(packet,candidate)):
            root=_write_root(facts[oid])
            if (root.get('role')=='state' or types.get(root['id'],{}).get('local_reference',{}).get('data_location')=='storage'):
                reference_entries.add(facts[oid]['function_id'])
        for row in result_guards['evaluations']+result_guards['blocking_proofs']:
            entry=facts[row['operation_id']]['function_id']
            wanted.add(entry);guard_entries.add(entry)
        for row in arithmetic_postconditions(packet,candidate):
            entry=facts[row['operation_id']]['function_id']
            wanted.add(entry);guard_entries.add(entry)
        path_entries.update(facts[row['operation_id']]['function_id']
                            for row in bindings(packet,candidate)['protection_path_exclusions'])
        for proof in native_entry_proofs(packet,candidate):
            guard_entries.add(facts[proof['operation_id']]['function_id'])
        for row in native_guard_counterexamples(packet,candidate):
            guard_entries.add(facts[row['operation_id']]['function_id'])
        for row in state_guard_proofs(packet,candidate):
            guard_entries.add(facts[row['operation_id']]['function_id'])
        for row in state_guard_counterexamples(packet,candidate):
            guard_entries.add(facts[row['operation_id']]['function_id'])
        if arithmetic_state_dependencies(packet,candidate) is not None:
            guard_entries.update(bindings(packet,candidate)['root_functions'])
        guard_entries.update(row['entry_id'] for row in addition_effect_witnesses(packet,candidate))
        wanted.update(guard_entries)
        for proof in result_guard_proofs(packet,candidate):
            wanted.add(facts[proof['operation_id']]['function_id'])
        for trigger in credit_constraints(packet, candidate)['relations']:
            if trigger['rule']=='repeat_unchanged_sender_credit':
                wanted.add(facts[trigger['evidence'][0]]['function_id'])
        if candidate['category']!='SWC-105':continue
        rules=causal_constraints(packet,candidate)
        for value in rules.get('conditional_evaluations',[]):
            wanted.update((value['setter_id'],facts[value['operation_id']]['function_id'],
                           facts[value['guard_id']]['function_id']))
    for fact in packet['evidence']:
        if fact.get('kind')=='function' and fact['id'] not in reference_entries:
            fact.pop('reference_binding_body',None)
        if fact.get('kind')=='function' and fact['id'] not in value_entries:
            fact.pop('current_call_value_shape',None)
        if fact.get('kind')=='function' and fact['id'] not in guard_entries:fact.pop('branch_count',None)
        if fact.get('kind')=='function' and fact['id'] not in wanted:
            fact.pop('body_shape',None)
            if fact['id'] not in path_entries:fact.pop('modifier_count',None)


def native_entry_proofs(packet, candidate):
    """Use the shared bounded path evaluator for local arithmetic/authority."""
    from contract_evidence.verification.core.evidence_semantics import guarded_entry_proofs
    return guarded_entry_proofs(packet, candidate)


def credit_constraints(packet, candidate):
    """Conditional credit questions, not deployment reachability certificates."""
    result=dict(relations=[],nonblocking_ids=[])
    if candidate['category']!='SWC-105':return result
    from contract_evidence.evidence.protocol.evidence_reasoning import _facts
    from contract_evidence.verification.core.evidence_grounding import bindings, _reversed_credit_guards, _prior_operand_write
    facts={f['id']:f for f in _facts(packet,candidate)};bound=bindings(packet,candidate)
    excluded=set();sender=dict(kind='builtin',role='message_sender')
    for oid in bound['reported_operations']:
        op=facts[oid];expr=op.get('expression',{});callee=expr.get('callee',{})
        args=expr.get('arguments',[]);entry=facts.get(op.get('function_id'),{})
        if (op.get('indexing_mode')!='ast' or expr.get('kind')!='call'
                or callee.get('role') not in ('send','transfer') or len(args)!=1):continue
        channels=[f for f in facts.values() if f.get('kind')=='call_relation'
            and (f.get('function_id'),f.get('order'))==(op['function_id'],op['order'])
            and f.get('binding_basis')=='compiler_ast' and f.get('resolution')=='external_boundary'
            and f.get('external_boundary',{}).get('operation')==callee['role']]
        if not channels:continue
        # The value exit cannot itself certify entitlement. Genuine entry
        # guards and accounting operations remain available as witnesses.
        excluded.add(oid)
        if callee.get('base')!=sender:continue
        amount=args[0]
        reversed_ids=set(_reversed_credit_guards(candidate,facts,dict(bound,reported_operations=[oid])))
        if oid in reversed_ids and amount.get('role')=='parameter' and not _prior_operand_write(facts,op):
            result['relations'].append(dict(rule='payout_exceeds_sender_credit',
                evidence=[oid,*sorted(k for k in reversed_ids if facts[k].get('kind')=='guard')],
                condition='Assume a funded successful payout with amount greater than sender credit. '
                    'The lower-bound comparison admits that amount; assess other guards and transaction rollback separately.'))
        if (callee['role']!='transfer' or amount.get('kind')!='index' or amount.get('index')!=sender
                or amount.get('base',{}).get('role')!='state' or amount.get('type_family')!='unsigned_integer'
                or type(amount.get('bits')) is not int or entry.get('function_kind')!='function'
                or entry.get('visibility') not in ('public','external')
                or entry.get('body_shape')!='single_expression' or entry.get('modifier_count')!=0
                or candidate.get('deferred_evidence_ids')):continue
        local=[f for f in facts.values() if f.get('function_id')==entry['id']]
        if (op.get('control_path')!=[] or any(f['kind'] in ('guard','control_transfer','missing_fact') for f in local)
                or [f['id'] for f in local if f['kind']=='operation']!=[oid]
                or [r['indexed_operation_count'] for r in candidate.get('operation_inventory',[])
                    if r['function_id']==entry['id']]!=[1]
                or any(f['kind']=='call_relation' and f not in channels for f in local)):continue
        result['relations'].append(dict(rule='repeat_unchanged_sender_credit',evidence=[oid,entry['id']],
            condition='Assume positive sender credit and funds for two successful calls by the same sender. '
                'This complete entry transfers the same credit twice without consuming it; assess entitlement and reachability separately.'))
    result['nonblocking_ids']=sorted(excluded)
    return result


def settled_authority(packet, facts, traces):
    result=dict(nonblocking_ids=[],closed_gaps=[],conditional_evaluations=[])
    # This union counter is only a conservative veto. Whole-function structural
    # certificates below establish completeness independently of other candidates.
    if packet.get('coverage',{}).get('omitted_context_operation_count') != 0:return result
    types={s['id']:s for s in packet.get('symbol_types',[])}
    excluded=set();closed=set()
    for trace in traces:
        if trace['rule']!='sender_controls_authority_after_setter':continue
        state=types.get(trace['state_id'],{})
        if state.get('type_family')!='address' or state.get('type_basis')!='compiler_ast':continue
        setter=facts[trace['setter_id']];op=facts[trace['operation_id']]
        entry=facts.get(op['function_id'],{});write=facts[trace['write_id']];guard=facts[trace['guard_id']]
        if (setter['id']==entry.get('id') or trace['setter_guard_ids']
                or any(f.get('function_kind')!='function' or f.get('visibility') not in ('public','external')
                       for f in (setter,entry))):continue
        applications=trace['guard_binding']['application_ids']
        if (setter.get('body_shape')!='single_expression' or setter.get('modifier_count')!=0
                or entry.get('modifier_count')!=len(applications)):continue
        functions={setter['id'],entry['id'],guard['function_id']}
        local=[f for f in facts.values() if f.get('function_id') in functions]
        guards=[f for f in local if f.get('kind')=='guard']
        if {f['id'] for f in guards}!={guard['id'],*applications}:continue
        if any(f.get('kind')=='control_transfer' for f in local):continue
        ops=[f for f in local if f.get('kind')=='operation']
        if (any(f.get('indexing_mode')!='ast' or f.get('control_path')!=[] for f in ops)
                or any(f.get('control_path')!=[] for f in guards)):continue
        comparisons=[f for f in ops if f.get('function_id')==guard['function_id']
            and f.get('order')==guard['order'] and f.get('expression',{}).get('callee')==dict(kind='builtin',role='require')
            and f.get('expression',{}).get('arguments')==[guard['condition']]]
        if len(comparisons)!=1:continue
        comparison=comparisons[0]
        if {f['id'] for f in ops}!={write['id'],op['id'],comparison['id']}:continue
        if guard['function_id']==entry['id']:
            if (applications or comparison['order']>=op['order']
                    or entry.get('body_shape')!='two_expressions'):continue
        else:
            modifier=facts.get(guard['function_id'],{})
            if (entry.get('body_shape')!='single_expression'
                    or modifier.get('body_shape')!='expression_then_placeholder'
                    or modifier.get('modifier_count')!=0):continue
            if len(applications)!=1:continue
            application=facts[applications[0]];alternatives=application.get('alternatives',[])
            if (application.get('resolution')!='resolved' or application.get('binding_basis')!='compiler_ast'
                    or application.get('continuation_function_id')!=entry['id'] or application.get('arguments')!=[]
                    or len(alternatives)!=1):continue
            alt=alternatives[0]
            if (alt.get('target_function_id')!=guard['function_id'] or alt.get('binding_status')!='bound_syntax'
                    or alt.get('argument_bindings')!=[] or alt.get('placeholder_count')!=1
                    or len(alt.get('placeholders',[]))!=1 or alt['placeholders'][0].get('control_path')!=[]):continue
            segments=alt.get('segments',[])
            if (len(segments)!=2 or segments[0].get('phase')!='before_placeholder'
                    or segments[0].get('operation_ids')!=[comparison['id']]
                    or segments[1].get('phase')!='after_placeholder' or segments[1].get('operation_ids')!=[]):continue
        channels=[f for f in local if f.get('kind')=='call_relation']
        if not channels or any((f.get('function_id'),f.get('order'))!=(op['function_id'],op['order'])
                or f.get('binding_basis')!='compiler_ast' or f.get('resolution')!='external_boundary'
                or f.get('external_boundary',{}).get('operation') not in ('send','transfer')
                or f.get('external_boundary',{}).get('receiver_basis')!='address_state_declaration'
                for f in channels):continue
        excluded.update(f['id'] for f in ops+guards)
        closed.update(('call_target',f['id']) for f in channels)
        closed.update(('state_binding',f['id']) for f in facts.values()
                      if f.get('kind')=='state_relation' and f.get('state_id')==trace['state_id'])
        result['conditional_evaluations'].append(dict(rule='same_sender_after_unrestricted_setter',
            guard_id=guard['id'],condition_value=True,setter_id=setter['id'],write_id=write['id'],
            operation_id=op['id'],state_id=trace['state_id'],
            preconditions=['The same caller invokes the setter and payout entries in that order.',
                           'A funded value exit is considered; deployment funding is not certified.'],
            consequence='The equality compares that caller with itself. A concrete address or recipient body '
                        'cannot change this authorization comparison; it does not block this sequence.'))
    result.update(nonblocking_ids=sorted(excluded),closed_gaps=[dict(kind=k,evidence_id=i) for k,i in sorted(closed)])
    return result
