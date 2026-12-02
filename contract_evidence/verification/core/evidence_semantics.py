"""Consume trusted native facts; lexical source order grants no proof authority.

The Slither adapter checks a conditional property of one reported operation,
not a contract-wide vulnerability label. Unknown/not_proven never mean safe.
"""
from contract_evidence.common.trees import walk_dicts as _nodes
from contract_evidence.evidence.protocol.evidence_reasoning import _facts
from contract_evidence.verification.core.evidence_grounding import bindings
from functools import lru_cache
import copy
import json


@lru_cache(maxsize=128)
def _guard_contradiction(encoded):
    """Cache only complete immutable formulas; unsupported/timeout is no proof."""
    try:
        import z3
    except ImportError:
        return False
    context=z3.Context()
    data=json.loads(encoded);types={s['id']:s for s in data['types']}
    nodes=0;variables={}
    def expression(value, depth=0):
        nonlocal nodes
        nodes+=1
        if nodes>128 or depth>16 or not isinstance(value,dict):raise ValueError()
        kind=value.get('kind')
        if kind=='tuple' and len(value.get('operands',[]))==1:
            return expression(value['operands'][0],depth+1)
        if kind=='literal' and type(value.get('value')) in (int,bool):
            return z3.BoolVal(value['value'],ctx=context) if type(value['value']) is bool else value['value']
        if kind=='builtin' and value.get('role')=='message_sender':return bounded('sender',160)
        if kind=='symbol' and value.get('role')=='parameter':
            typ=types.get(value['id'],{})
            if typ.get('type_basis')!='compiler_ast':raise ValueError()
            if typ.get('type_family')=='boolean':
                variables[value['id']]=z3.Bool(value['id'],ctx=context);return variables[value['id']]
            bits=160 if typ.get('type_family')=='address' else typ.get('bits') if typ.get('type_family')=='unsigned_integer' else None
            if type(bits) is not int or bits not in range(8,257,8):raise ValueError()
            return bounded(value['id'],bits)
        if kind=='type_conversion' and value.get('callee')==dict(kind='builtin',role='address'):
            args=value.get('arguments',[])
            if len(args)!=1:raise ValueError()
            literal=expression(args[0],depth+1)
            if type(literal) is not int or not 0<=literal<2**160:raise ValueError()
            return z3.IntVal(literal,ctx=context)
        if kind=='unary' and value.get('operator')=='!':
            operand=expression(value.get('operand'),depth+1)
            if not z3.is_bool(operand):raise ValueError()
            return z3.Not(operand)
        if kind=='binary' and len(value.get('operands',[]))==2:
            left,right=[expression(x,depth+1) for x in value['operands']];op=value.get('operator')
            if op in ('&&','||'):
                if not z3.is_bool(left) or not z3.is_bool(right):raise ValueError()
                return z3.And(left,right) if op=='&&' else z3.Or(left,right)
            left,right=coerce(left,right)
            if op in ('==','!='):return left==right if op=='==' else left!=right
            if not z3.is_int(left):raise ValueError()
            if op=='<':return left<right
            if op=='<=':return left<=right
            if op=='>':return left>right
            if op=='>=':return left>=right
        raise ValueError()
    def coerce(left,right):
        if type(left) is int and left>=0:left=z3.IntVal(left,ctx=context)
        if type(right) is int and right>=0:right=z3.IntVal(right,ctx=context)
        if not isinstance(left,z3.ExprRef) or not isinstance(right,z3.ExprRef) or left.sort()!=right.sort():raise ValueError()
        return left,right
    def bounded(name,bits):
        # Only comparisons are translated, so bounded mathematical integers
        # exactly model these unsigned/address values without bit blasting.
        value=z3.Int(name,ctx=context);variables[name]=value;solver.add(value>=0,value<2**bits);return value
    try:
        solver=z3.Solver(ctx=context);solver.set(timeout=50,rlimit=20000)
        for condition,positive in data['conditions']:
            predicate=expression(condition)
            if not z3.is_bool(predicate):raise ValueError()
            solver.add(predicate if positive else z3.Not(predicate))
        risk=data['risk']
        if risk['kind']=='underflow':
            left,right=coerce(*(expression(x) for x in risk['operands']))
            if not z3.is_int(left) or type(risk['bits']) is not int or risk['bits'] not in range(8,257,8):raise ValueError()
            solver.add(left<right)
        elif risk['kind']=='unauthorized_sender':
            for address in risk.get('addresses',[risk.get('address')]):
                if type(address) is not int or not 0<=address<2**160:raise ValueError()
                solver.add(bounded('sender',160)!=address)
        else:raise ValueError()
        status=solver.check()
        if data.get('query')=='counterexample':
            if status!=z3.sat:return None
            model=solver.model()
            values={key:model.eval(value,model_completion=True) for key,value in variables.items()}
            converted={key:z3.is_true(value) if z3.is_bool(value) else value.as_long() for key,value in values.items()}
            return dict(message_sender=converted.pop('sender',None),parameters=converted)
        return status==z3.unsat
    except (ValueError,KeyError,TypeError,z3.Z3Exception):
        return False


def _entry_queries(packet,candidate,*,arithmetic_operators=('-',)):
    """Contradict a local trigger using complete acyclic execution conditions.

    The compiler certifies only blocks/if/expression statements. Full branch and
    operation inventories plus prefix paths establish which earlier checks are
    executed; an ordinal alone never grants authority. Immutable typed operands
    avoid assuming state invariants, aliases or reaching definitions.
    """
    category=candidate['category']
    if category not in ('SWC-101','SWC-106','SWC-112') or candidate.get('deferred_evidence_ids'):return []
    from contract_evidence.verification.core.evidence_grounding import _native_authority
    from contract_evidence.evidence.model.evidence_packet import _Projection
    facts={f['id']:f for f in _facts(packet,candidate)};bound=bindings(packet,candidate)
    reported=bound['reported_operations'];reports=[f for f in facts.values() if f['kind']=='report']
    if not reported or not reports or any(f['kind']=='missing_fact' for f in facts.values()):return []
    if category=='SWC-101':
        compiler=packet.get('compiler',{})
        if compiler.get('status')!='known' or not [0,0,0]<compiler.get('version',[])<[0,8,0]:return []
        if any(not r.get('operation_ids') or not set(r['operation_ids'])<=set(r.get('direct_operation_ids',[])) for r in reports):return []
        operations=reported
    else:
        triggers,_=_native_authority(candidate,facts,bound)
        if len(triggers)!=1:return []
        operations=[triggers[0]['evidence'][0]];effect=facts[operations[0]]
        equivalent={effect['id']}
        for guard in facts.values():
            if (guard.get('function_id')!=effect['function_id'] or guard.get('condition')!=effect['expression']
                    or guard.get('guard_kind') not in ('require','assert')
                    or not any(r.get('operation_id')==effect['id'] and r.get('source_order')=='overlaps'
                        and r.get('scope_relation')=='encloses_risk_syntax' for r in guard.get('operation_relations',[]))):continue
            equivalent.update(f['id'] for f in facts.values() if f.get('indexing_mode')=='ast'
                and f.get('function_id')==effect['function_id'] and f.get('order')==guard['order']
                and f.get('expression',{}).get('callee')==dict(kind='builtin',role=guard['guard_kind'])
                and f.get('expression',{}).get('arguments',[])[:1]==[effect['expression']])
        if not set(reported)<=equivalent or any(effect['id'] not in r.get('operation_ids',[]) for r in reports):return []
    result=[]
    for oid in operations:
        op=facts[oid];entry=facts.get(op.get('function_id'),{})
        local=[f for f in facts.values() if f.get('function_id')==entry.get('id')]
        ops=[f for f in local if f['kind']=='operation'];guards=[f for f in local if f['kind']=='guard']
        if (entry.get('function_kind')!='function' or entry.get('visibility') not in ('public','external')
                or entry.get('body_shape') not in ('single_expression','two_expressions','if_chain','acyclic_body')
                or entry.get('modifier_count')!=0 or type(entry.get('branch_count')) is not int
                or entry['branch_count']!=sum(g.get('guard_kind')=='if' for g in guards)
                or [r['indexed_operation_count'] for r in candidate.get('operation_inventory',[]) if r['function_id']==entry['id']]!=[len(ops)]
                or any(f.get('indexing_mode')!='ast' for f in ops)
                or any(f['kind']=='control_transfer' or f['kind']=='call_relation' and f.get('resolution')!='external_boundary' for f in local)):
            return []
        parameters={s['id'] for f in ops for s in _symbols(f.get('expression')) if s.get('role')=='parameter'}
        if any(_Projection.written_symbols(f.get('expression')) & parameters for f in ops):return []
        def path(fact):
            steps=fact.get('control_path')
            if not isinstance(steps,list):return None
            seen=[]
            for step in steps:
                guard=facts.get(step.get('guard_id'),{})
                if (guard.get('guard_kind')!='if' or guard.get('function_id')!=entry['id']
                        or step.get('branch') not in ('true_branch','false_branch')
                        or guard.get('control_path')!=seen):return None
                seen.append(step)
            return steps
        op_path=path(op)
        if op_path is None:return []
        conditions=[];witnesses=[]
        for step in op_path:
            guard=facts[step['guard_id']]
            conditions.append([guard.get('condition'),step['branch']=='true_branch']);witnesses.append(guard['id'])
        for guard in guards:
            guard_path=path(guard)
            if (guard.get('guard_kind') not in ('require','assert') or guard_path is None
                    or op_path[:len(guard_path)]!=guard_path
                    or not any(r.get('operation_id')==oid and r.get('source_order')=='before' for r in guard.get('operation_relations',[]))):continue
            checks=[f for f in ops if f.get('order')==guard.get('order')
                    and f.get('expression',{}).get('callee')==dict(kind='builtin',role=guard['guard_kind'])
                    and f.get('expression',{}).get('arguments',[])[:1]==[guard.get('condition')]]
            if len(checks)!=1:continue
            conditions.append([guard.get('condition'),True]);witnesses.append(guard['id'])
        if len(conditions)>8:return []
        if category=='SWC-101':
            expr=op.get('expression',{})
            if (op.get('operation')!='arithmetic' or expr.get('kind')!='binary' or expr.get('operator') not in arithmetic_operators
                    or expr.get('type_family')!='unsigned_integer' or type(expr.get('bits')) is not int):return []
            risks=[dict(kind='underflow' if expr['operator']=='-' else 'overflow',operands=expr.get('operands',[]),bits=expr['bits'])]
        else:
            # A literal allowlist identity is immutable; mutable owner/target
            # values cannot invent an authorization policy for this certificate.
            values={node['arguments'][0]['value'] for condition,_ in conditions for node in _nodes(condition)
                if node.get('kind')=='type_conversion' and node.get('callee')==dict(kind='builtin',role='address')
                and len(node.get('arguments',[]))==1 and node['arguments'][0].get('kind')=='literal'
                and type(node['arguments'][0].get('value')) is int and 0<=node['arguments'][0]['value']<2**160}
            risks=[dict(kind='unauthorized_sender',address=x) for x in sorted(values)]
        formula=dict(conditions=conditions,types=packet.get('symbol_types',[]))
        result.append(dict(operation_id=oid,entry_id=entry['id'],witnesses=witnesses,formula=formula,risks=risks))
    return result


def guarded_entry_proofs(packet,candidate):
    result=[];category=candidate['category']
    for query in _entry_queries(packet,candidate):
        formula=query['formula']
        if not formula['conditions'] or not any(_guard_contradiction(json.dumps(dict(formula,risk=risk),sort_keys=True,
                separators=(',',':'))) for risk in query['risks']):return []
        result.append(dict(rule='guarded_unsigned_subtraction_in_range' if category=='SWC-101' else 'fixed_sender_gate_before_native_effect',
            operation_id=query['operation_id'],evidence_ids=[query['entry_id'],query['operation_id'],*query['witnesses']],
            condition='The complete acyclic entry conditions contradict this local risk trigger over immutable typed inputs. '
                      'This proves only the reported operation property, not whole-contract safety.'))
    return result


def native_guard_counterexamples(packet,candidate):
    """A caller-only Boolean gate admits an unlisted sender; not an exploit.

    Other target restrictions, state policies and later rollback checks remain
    legitimate witnesses. A compound target policy is never reduced to caller
    identity. All literal allowlist addresses are excluded together.
    """
    if candidate['category'] not in ('SWC-106','SWC-112'):return []
    facts={f['id']:f for f in _facts(packet,candidate)}
    types={s['id']:s for s in packet.get('symbol_types',[])};result=[]
    for query in _entry_queries(packet,candidate):
        addresses=[r['address'] for r in query['risks']]
        if not addresses:continue
        risk=dict(kind='unauthorized_sender',addresses=addresses)
        witness=_guard_contradiction(json.dumps(dict(query['formula'],risk=risk,query='counterexample'),
                                                sort_keys=True,separators=(',',':')))
        if not witness:continue
        # The same assignment satisfies the queried Boolean input checks (or
        # selects the operation's if branch). Later checks are not in this
        # set: require(!bypass) after the effect can still roll it back.
        input_checks=[]
        for key in query['witnesses']:
            context=facts[key].get('condition',{});nodes=list(_nodes(context))
            if (all(n.get('kind') in ('symbol','literal','binary','unary','tuple') for n in nodes)
                    and all(s.get('role')=='parameter' and types.get(s['id'],{}).get('type_family')=='boolean'
                            for s in _symbols(context))):input_checks.append(key)
        for gid in query['witnesses']:
            guard=facts[gid];condition=guard.get('condition',{});nodes=list(_nodes(condition));symbols=list(_symbols(condition))
            if (not symbols or not any(n==dict(kind='builtin',role='message_sender') for n in nodes)
                    or any(s.get('role')!='parameter' or types.get(s['id'],{}).get('type_family')!='boolean'
                           or types.get(s['id'],{}).get('type_basis')!='compiler_ast' for s in symbols)
                    or any(n.get('kind') not in ('symbol','builtin','literal','binary','unary','tuple','type_conversion') for n in nodes)
                    or any(n.get('kind')=='builtin' and n.get('role') not in ('message_sender','address') for n in nodes)):
                continue
            aliases=[f['id'] for f in facts.values() if f.get('kind')=='operation'
                and f.get('function_id')==guard['function_id'] and f.get('order')==guard['order']
                and f.get('expression',{}).get('callee')==dict(kind='builtin',role=guard.get('guard_kind'))
                and f.get('expression',{}).get('arguments',[])[:1]==[condition]]
            result.append(dict(operation_id=query['operation_id'],guard_id=gid,evidence_ids=[gid,*aliases,*input_checks],
                input_witness=copy.deepcopy(witness),condition='These immutable inputs admit an unlisted sender through this caller-only guard. '
                    'It cannot serve as an authorization blocker. Evaluate other restrictions and rollback separately; this is not an exploit proof.'))
    return result


def arithmetic_state_dependencies(packet,candidate):
    """State reads relevant to complete local arithmetic, including rollback.

    This is a syntactic dependency closure, not a solver safety result. A plain
    scalar destination write does not read its previous value. Opaque calls,
    local aliases and incomplete/type-unknown expressions preserve old options.
    """
    if candidate['category']!='SWC-101':return None
    queries=_entry_queries(packet,candidate)
    if not queries:return None
    from contract_evidence.evidence.protocol.evidence_reasoning import _unknown_expression
    facts={f['id']:f for f in _facts(packet,candidate)}
    entries={q['entry_id'] for q in queries};types={s['id']:s for s in packet.get('symbol_types',[])}
    reads={}
    for fact in facts.values():
        if fact.get('function_id') not in entries:continue
        if fact['kind'] not in ('operation','guard'):continue
        expr=fact.get('expression') if fact['kind']=='operation' else fact.get('condition')
        if not isinstance(expr,dict) or _unknown_expression(expr):return None
        nodes=list(_nodes(expr));symbols=list(_symbols(expr))
        if any(s.get('role')=='local' or types.get(s['id'],{}).get('type_basis')!='compiler_ast' for s in symbols):return None
        if any(n.get('kind')=='call' and n.get('callee') not in (
                dict(kind='builtin',role='require'),dict(kind='builtin',role='assert')) for n in nodes):return None
        operands=expr.get('operands',[])
        if (expr.get('kind')=='assignment' and expr.get('operator')=='=' and len(operands)==2
                and operands[0].get('kind')=='symbol' and operands[0].get('role')=='state'):
            expr=operands[1]
        for symbol in _symbols(expr):
            if symbol.get('role')=='state':reads.setdefault(symbol['id'],set()).add(fact['id'])
    return {f['id']:sorted(reads[f['state_id']]) for f in facts.values()
            if f['kind']=='state_relation' and f.get('state_id') in reads}


def _symbols(value):
    return (node for node in _nodes(value) if node.get('kind')=='symbol')


@lru_cache(maxsize=128)
def _state_guard_query(encoded):
    """Bounded local query over certified common reads, never reachability."""
    try:
        import z3
    except ImportError:
        return False
    # Witnesses are model-visible frozen inputs. A shared Z3 context lets prior
    # queries change SAT tie-breaking even for the same immutable formula.
    context=z3.Context()
    data=json.loads(encoded);types={s['id']:s for s in data['types']};atoms={};count=0
    def typ(node):
        kind=node.get('kind')
        if kind=='tuple' and len(node.get('operands',[]))==1:return typ(node['operands'][0])
        if kind=='literal':return 'bool' if type(node.get('value')) is bool else None
        if kind=='symbol':
            info=types.get(node.get('id'),{})
            if node.get('role') not in ('state','parameter') or info.get('type_basis')!='compiler_ast':raise ValueError()
        elif kind=='builtin':
            if node.get('role')=='message_value':return 256
            if node.get('role')=='message_sender':return 160
            raise ValueError()
        else:info=node
        if info.get('type_family')=='boolean':return 'bool'
        if info.get('type_family')=='address':return 160
        bits=info.get('bits')
        if info.get('type_family')=='unsigned_integer' and type(bits) is int and bits in range(8,257,8):return bits
        raise ValueError()
    def atom(node,sort):
        key=json.dumps(node,sort_keys=True,separators=(',',':'))
        if key not in atoms:
            atoms[key]=z3.Bool('v'+str(len(atoms)),ctx=context) if sort=='bool' else z3.BitVec('v'+str(len(atoms)),sort,ctx=context)
        return atoms[key]
    def expression(node,expected=None,depth=0):
        nonlocal count
        count+=1
        if count>128 or depth>16 or not isinstance(node,dict):raise ValueError()
        kind=node.get('kind')
        if kind=='tuple' and len(node.get('operands',[]))==1:
            return expression(node['operands'][0],expected,depth+1)
        sort=typ(node)
        if kind=='literal':
            value=node.get('value')
            if type(value) is bool:
                if expected not in (None,'bool'):raise ValueError()
                return z3.BoolVal(value,ctx=context)
            if type(value) is not int or type(expected) is not int or not 0<=value<2**expected:raise ValueError()
            return z3.BitVecVal(value,expected,ctx=context)
        if expected is not None and sort!=expected:raise ValueError()
        if kind in ('symbol','builtin'):return atom(node,sort)
        if kind=='index':
            base=node.get('base',{});key=node.get('index',{});metadata=types.get(base.get('id'),{})
            if (base.get('kind')!='symbol' or base.get('role')!='state'
                    or metadata.get('type_basis')!='compiler_ast' or metadata.get('type_family')!='mapping'
                    or key.get('kind') not in ('symbol','builtin','literal')
                    or key.get('kind')=='symbol' and key.get('role')!='parameter'):raise ValueError()
            if key.get('kind')=='literal':
                if type(key.get('value')) is not int or not 0<=key['value']<2**256:raise ValueError()
            else:expression(key,depth=depth+1)
            # Distinct symbolic keys may alias. Independent reads overapproximate
            # that equality; every intervening write to the entire base is vetoed.
            return atom(node,sort)
        if kind=='unary' and node.get('operator')=='!':
            return z3.Not(expression(node.get('operand'), 'bool', depth+1))
        if kind=='binary' and len(node.get('operands',[]))==2:
            left,right=node['operands'];op=node.get('operator')
            operand_sort=sort if op in ('+','-') else typ(left) or typ(right)
            if operand_sort is None:raise ValueError()
            a,b=[expression(n,operand_sort,depth+1) for n in (left,right)]
            if op in ('&&','||') and operand_sort=='bool':return z3.And(a,b) if op=='&&' else z3.Or(a,b)
            if op in ('==','!='):return a==b if op=='==' else a!=b
            if type(operand_sort) is not int:raise ValueError()
            if op=='+':return a+b
            if op=='-':return a-b
            # Equivalent redundant non-strict bounds let the solver expose
            # order contradictions without bit-blasting a wide arithmetic term.
            if op=='<':return z3.ULT(a,b)
            if op=='<=':return z3.ULE(a,b)
            if op=='>':return z3.And(z3.UGT(a,b),z3.UGE(a,b))
            if op=='>=':return z3.UGE(a,b)
        raise ValueError()
    try:
        operation=data['operation'];bits=typ(operation)
        if type(bits) is not int or operation.get('operator') not in ('+','-'):return False
        a,b=[expression(n,bits) for n in operation['operands']]
        guard=expression(data['guard'],'bool')
        risk=z3.ULT(a+b,a) if operation['operator']=='+' else z3.ULT(a,b)
        condition=guard if data['positive'] else z3.Not(guard)
        if data.get('query')=='counterexample':
            risk=z3.And(risk,z3.ULE(a+b,a) if operation['operator']=='+' else z3.ULE(a,b))
            for other in data.get('other_guards',[]):
                term=expression(other['condition'],'bool')
                condition=z3.And(condition,term if other['positive'] else z3.Not(term))
            # Independent symbolic slots overapproximate aliases for UNSAT.
            # A SAT witness needs an actual storage valuation; this first scope
            # allows only one identical indexed read per mapping declaration.
            slots={}
            for key in atoms:
                node=json.loads(key)
                if node.get('kind')=='index':slots.setdefault(node['base']['id'],set()).add(key)
            if any(len(keys)>1 for keys in slots.values()):return False
        fixed=[]
        for assignment in data.get('fixed_assignments',[]):
            node=assignment['expression'];value=assignment['value']
            if node.get('kind')!='symbol' or node.get('role')!='state' or type(value) is not int:raise ValueError()
            fixed.append(expression(node)==expression(dict(kind='literal',literal_kind='integer',value=value),typ(node)))
        # Bound deterministic solver work rather than scheduler-dependent wall
        # time; unknown at the resource limit still provides no certificate.
        solver=z3.Solver(ctx=context);solver.set(rlimit=100000 if data.get('query')=='counterexample' else 20000)
        solver.add(condition,risk,*fixed)
        if data.get('query')=='counterexample':
            if solver.check()!=z3.sat:return False
            model=solver.model();assignments=[]
            for key,term in atoms.items():
                value=model.eval(term,model_completion=True)
                assignments.append(dict(expression=json.loads(key),value=z3.is_true(value) if z3.is_bool(value) else value.as_long()))
            solver.reset();solver.add(risk,z3.Not(condition),*fixed)
            return dict(assignments=assignments,risk_implies_continuation=solver.check()==z3.unsat)
        return solver.check()==z3.unsat
    except (ValueError,KeyError,TypeError,z3.Z3Exception):return False


def state_initialization_evaluations(packet,candidate):
    """Exact arithmetic over certified scalar storage, conditional on evaluation.

    No input/state reachability is inferred from a conditional SAT valuation.
    Mutable state and nested arithmetic remain outside this small evaluation.
    """
    if candidate['category']!='SWC-101' or candidate.get('deferred_evidence_ids'):return []
    compiler=packet.get('compiler',{})
    if compiler.get('status')!='known' or not [0,0,0]<compiler.get('version',[])<[0,8,0]:return []
    from contract_evidence.evidence.model.evidence_packet import invariant_state_value
    facts={f['id']:f for f in _facts(packet,candidate)};reported=bindings(packet,candidate)['reported_operations']
    if not reported or len(reported)>8 or any(f['kind']=='missing_fact' for f in facts.values()):return []
    reports=[f for f in facts.values() if f['kind']=='report']
    if not reports or any(not r.get('operation_ids') or not set(r['operation_ids'])<=set(r.get('direct_operation_ids',[])) for r in reports):return []
    types={s['id']:s for s in packet.get('symbol_types',[])};evaluations=[]
    for oid in reported:
        op=facts[oid];expr=op.get('expression',{});entry=facts.get(op.get('function_id'),{})
        if (op.get('indexing_mode')!='ast' or op.get('operation')!='arithmetic'
                or expr.get('kind')!='binary' or expr.get('operator') not in ('+','-')
                or expr.get('type_family')!='unsigned_integer' or type(expr.get('bits')) is not int
                or expr['bits'] not in range(8,257,8) or len(expr.get('operands',[]))!=2
                or entry.get('function_kind')!='function' or entry.get('visibility') not in ('public','external')):return []
        values=[];witnesses=[];bits=expr['bits']
        for operand in expr['operands']:
            if operand.get('kind')=='literal':
                value=operand.get('value')
                if operand.get('literal_kind')!='integer' or type(value) is not int or not 0<=value<2**bits:return []
                values.append(value);continue
            if operand.get('kind')!='symbol' or operand.get('role')!='state':return []
            rows=[f for f in facts.values() if f['kind']=='state_relation' and f.get('state_id')==operand['id']]
            if len(rows)!=1:return []
            row=rows[0];life=row.get('state_lifecycle',{})
            value=invariant_state_value(life,operand['id'],types.get(operand['id'],{}))
            if (type(value) is not int or not 0<=value<2**bits or life.get('value_status')!='invariant'
                    or type(life.get('value')) is not int or life['value']!=value):return []
            values.append(value);witnesses.append(row['id'])
        if not witnesses:return []
        result=values[0]+values[1] if expr['operator']=='+' else values[0]-values[1]
        evaluations.append(dict(operation_id=oid,evidence_ids=[entry['id'],*sorted(set(witnesses)),oid],
            state_evidence_ids=sorted(set(witnesses)),operator=expr['operator'],bits=bits,operand_values=values,
            mathematical_result=result,wrapped_result=result%(2**bits),out_of_range=not 0<=result<2**bits,
            condition='After successful construction, certified scalar values fix these operands. If this bound '
                      'operation executes, these are its arithmetic results. Guards, rollback and path reachability '
                      'must be assessed separately; this is not an execution or exploit certificate.'))
    return evaluations


def state_initialization_proofs(packet,candidate):
    """In-range proof only when every reported fixed arithmetic passes the solver."""
    proofs=[]
    for row in state_initialization_evaluations(packet,candidate):
        if row['out_of_range']:return []
        operands=[dict(kind='literal',literal_kind='integer',value=v) for v in row['operand_values']]
        expr=dict(kind='binary',operator=row['operator'],type_family='unsigned_integer',bits=row['bits'],operands=operands)
        query=dict(operation=expr,guard=dict(kind='literal',literal_kind='boolean',value=True),
                   positive=True,types=packet.get('symbol_types',[]))
        if not _state_guard_query(json.dumps(query,sort_keys=True,separators=(',',':'))):return []
        proofs.append(dict(rule='invariant_state_arithmetic_in_range',operation_id=row['operation_id'],
            evidence_ids=row['evidence_ids'],
            condition='After successful construction, the complete single-contract scalar lifecycle fixes these operands. '
                      'This bound arithmetic stays in range. No other operation or vulnerability is certified.'))
    return proofs


def _state_guard_queries(packet,candidate):
    """Certified guard/operation pairs; callers choose the proof obligation."""
    if candidate['category']!='SWC-101':return []
    compiler=packet.get('compiler',{})
    if compiler.get('status')!='known' or not [0,0,0]<compiler.get('version',[])<[0,8,0]:return []
    from contract_evidence.evidence.model.evidence_packet import _Projection
    from contract_evidence.evidence.protocol.evidence_reasoning import _unknown_expression
    facts={f['id']:f for f in _facts(packet,candidate)};bound=bindings(packet,candidate)
    reported=bound['reported_operations'];reports=[f for f in facts.values() if f['kind']=='report']
    if not reported or len(reported)>8 or not reports:return []
    if any(not r.get('operation_ids') or not set(r['operation_ids'])<=set(r.get('direct_operation_ids',[])) for r in reports):return []
    result=[]
    for oid in reported:
        op=facts[oid];entry=facts.get(op.get('function_id'),{});expr=op.get('expression',{})
        if (op.get('operation')!='arithmetic' or expr.get('type_family')!='unsigned_integer'
                or type(expr.get('bits')) is not int or len(expr.get('operands',[]))!=2):return []
        if expr.get('kind')=='assignment' and expr.get('operator') in ('+=','-='):
            arithmetic=dict(expr,kind='binary',operator=expr['operator'][0])
        elif expr.get('kind')=='binary' and expr.get('operator') in ('+','-'):arithmetic=expr
        else:return []
        # A safe outer result must not hide wrapping arithmetic in an operand.
        if any(n.get('kind') in ('binary','unary','assignment','call','conditional','type_conversion')
               for operand in arithmetic['operands'] for n in _nodes(operand)):return []
        local=[f for f in facts.values() if f.get('function_id')==entry.get('id')]
        ops=[f for f in local if f['kind']=='operation'];guards=[f for f in local if f['kind']=='guard']
        if (entry.get('function_kind')!='function' or entry.get('visibility') not in ('public','external')
                or entry.get('modifier_count')!=0 or type(entry.get('branch_count')) is not int
                or entry.get('body_shape') not in ('single_expression','two_expressions','if_chain','acyclic_body')
                or entry['branch_count']!=sum(g.get('guard_kind')=='if' for g in guards)
                or [r['indexed_operation_count'] for r in candidate.get('operation_inventory',[]) if r['function_id']==entry['id']]!=[len(ops)]
                or len(ops)>96 or len(guards)>16 or any(f.get('indexing_mode')!='ast' for f in ops)
                or any(f['kind'] in ('control_transfer','call_relation') for f in local)
                or any(f['kind']=='missing_fact' and (not f.get('related_ids') or entry['id'] in f['related_ids']) for f in facts.values())):return []
        if any(_unknown_expression(f.get('expression',{})) for f in ops):return []
        # Source offsets do not order sibling expression evaluation. Until
        # statement/effect ordering is certified, any other call vetoes sharing
        # read versions, even when its source offset follows the operation.
        if any(n.get('kind')=='call' and n.get('callee') not in (
                dict(kind='builtin',role='require'),dict(kind='builtin',role='assert'))
               for f in ops for n in _nodes(f.get('expression'))):return []
        def path(fact):
            steps=fact.get('control_path')
            if not isinstance(steps,list):return None
            prefix=[]
            for step in steps:
                guard=facts.get(step.get('guard_id'),{})
                if (guard.get('function_id')!=entry['id'] or guard.get('guard_kind')!='if'
                        or guard.get('control_path')!=prefix or step.get('branch') not in ('true_branch','false_branch')):return None
                prefix.append(step)
            return steps
        op_path=path(op)
        if op_path is None:return []
        for guard in guards:
            guard_path=path(guard)
            if guard_path is None:continue
            positive=True;overlaps=False
            if guard.get('guard_kind')=='if':
                steps=[s for s in op_path if s['guard_id']==guard['id']]
                if len(steps)!=1:continue
                positive=steps[0]['branch']=='true_branch'
            elif guard.get('guard_kind') in ('require','assert'):
                if op_path[:len(guard_path)]!=guard_path:continue
                relation=[r for r in guard.get('operation_relations',[]) if r.get('operation_id')==oid]
                overlaps=any(r.get('source_order')=='overlaps' and r.get('scope_relation')=='encloses_risk_syntax' for r in relation)
                if not overlaps and not any(r.get('source_order')=='before' for r in relation):continue
                aliases=[f for f in ops if f['order']==guard['order']
                    and f.get('expression',{}).get('callee')==dict(kind='builtin',role=guard['guard_kind'])
                    and f.get('expression',{}).get('arguments',[])[:1]==[guard.get('condition')]]
                if len(aliases)!=1:continue
            else:continue
            condition=guard.get('condition',{})
            reads={s['id'] for s in _symbols([condition,arithmetic])}
            state_reads=sorted({s['id'] for s in _symbols([condition,arithmetic]) if s.get('role')=='state'})
            if not state_reads:continue
            # Later source positions can execute first within sibling expressions.
            # Conservatively veto all subsequent may-alias writes, except the
            # exact reported compound write (which follows its own operand reads).
            writes=[f for f in ops if guard['order']<f['order']
                    and not (f['order']==op['order'] and f.get('expression')==expr)]
            if overlaps:writes=[]  # pure guard expression is evaluated atomically
            if any(_Projection.written_symbols(f.get('expression',{})) & reads for f in writes):continue
            result.append(dict(operation_id=oid,entry_id=entry['id'],guard_id=guard['id'],
                state_read_ids=state_reads,query=dict(operation=arithmetic,guard=condition,positive=positive,
                                                     types=packet.get('symbol_types',[]))))
    return result


def state_guard_proofs(packet,candidate):
    """All reported operations have a necessary same-version blocking guard."""
    proofs={}
    for row in _state_guard_queries(packet,candidate):
        oid=row['operation_id'];gid=row['guard_id']
        if oid in proofs or not _state_guard_query(json.dumps(row['query'],sort_keys=True,separators=(',',':'))):continue
        proofs[oid]=dict(rule='same_version_guard_blocks_unsigned_wrap',operation_id=oid,
            evidence_ids=[row['entry_id'],oid,gid],state_read_ids=row['state_read_ids'],version_interval=[gid,oid],
            condition='The bound guard rejects unsigned wrap over these unchanged storage/input reads. '
                      'A require/assert may evaluate a wrapped expression then abort. This proves only this local blocking property.')
    reported=bindings(packet,candidate)['reported_operations']
    return [proofs[k] for k in reported] if reported and all(k in proofs for k in reported) else []


def state_guard_counterexamples(packet,candidate):
    """A conditional storage/input valuation passes the actual prefix guards.

    Certified scalar operands constrain the query when available. This does not
    establish reachability: unrelated guards and later rollback remain open.
    """
    from contract_evidence.evidence.model.evidence_packet import _Projection
    queries=_state_guard_queries(packet,candidate)
    facts={f['id']:f for f in _facts(packet,candidate)};result=[]
    types={s['id']:s for s in packet.get('symbol_types',[])}
    fixed={r['operation_id']:r for r in state_initialization_evaluations(packet,candidate)}
    for oid in dict.fromkeys(q['operation_id'] for q in queries):
        group=[q for q in queries if q['operation_id']==oid];op=facts[oid]
        if oid in fixed and not fixed[oid]['out_of_range']:continue
        local=[f for f in facts.values() if f.get('function_id')==op['function_id']]
        guards=[f for f in local if f['kind']=='guard']
        # Missing an earlier branch/condition could manufacture an infeasible
        # bypass (e.g. a Boolean bypass disabled by an enclosing if).
        if any(g['order']<=op['order'] and g['id'] not in {q['guard_id'] for q in group} for g in guards):continue
        reads={s['id'] for q in group for s in _symbols([q['query']['operation'],q['query']['guard']])}
        ops=[f for f in local if f['kind']=='operation']
        aliases={}
        for row in group:
            guard=facts[row['guard_id']]
            aliases[guard['id']]=[f['id'] for f in ops if f['order']==guard['order']
                and f.get('expression',{}).get('callee')==dict(kind='builtin',role=guard.get('guard_kind'))
                and f.get('expression',{}).get('arguments',[])[:1]==[guard.get('condition')]]
        covered={k for ids in aliases.values() for k in ids}
        if any(f['order']<=op['order'] and f.get('expression',{}).get('callee') in (
                dict(kind='builtin',role='require'),dict(kind='builtin',role='assert'))
                and f['id'] not in covered for f in ops):continue
        if any(_Projection.written_symbols(f.get('expression',{})) & reads for f in ops
               if not (f['order']==op['order'] and f.get('expression')==op['expression'])):continue
        query=dict(group[0]['query'],query='counterexample',other_guards=[
            dict(condition=q['query']['guard'],positive=q['query']['positive']) for q in group[1:]])
        if oid in fixed:
            query['fixed_assignments']=[dict(expression=operand,value=value)
                for operand,value in zip(query['operation']['operands'],fixed[oid]['operand_values'])
                if operand.get('kind')=='symbol' and operand.get('role')=='state']
        witness=_state_guard_query(json.dumps(query,sort_keys=True,separators=(',',':')))
        if not witness:continue
        operands=group[0]['query']['operation']['operands']
        operand_symbols={s['id'] for s in _symbols(operands)}
        operand_builtins=[n for n in _nodes(operands) if n.get('kind')=='builtin']
        for row in group:
            guard=facts[row['guard_id']]
            nodes=list(_nodes(guard['condition']))
            # Independent state/permission policies constrain the joint query,
            # but SAT does not disprove those policies. Restrict rejected guards
            # to the actual arithmetic values plus immutable Boolean inputs.
            if not any(n==operand for n in nodes for operand in operands if operand.get('kind')!='literal'):continue
            if any(s['id'] not in operand_symbols and not (s.get('role')=='parameter'
                    and types.get(s['id'],{}).get('type_family')=='boolean') for s in _symbols(nodes)):continue
            if any(n.get('kind')=='builtin' and n not in operand_builtins for n in nodes):continue
            result.append(dict(operation_id=oid,guard_id=guard['id'],evidence_ids=[guard['id'],*aliases[guard['id']]],
                input_witness=copy.deepcopy(witness),condition='This conditional valuation wraps and passes the supplied prefix guards. '
                'It is not a reachable-state or exploit proof. Evaluate independent protections and later rollback separately.'))
    return result


def resolved_state_guard_protection(packet,candidate,examples):
    """Close only the protection question of a complete, risk-implied entry."""
    if not examples or candidate.get('deferred_evidence_ids'):return []
    facts={f['id']:f for f in _facts(packet,candidate)}
    if any(f['kind']=='missing_fact' for f in facts.values()):return []
    reported=bindings(packet,candidate)['reported_operations']
    if len(reported)!=1 or any(not r['input_witness']['risk_implies_continuation'] for r in examples):return []
    op=facts[reported[0]];local=[f for f in facts.values() if f.get('function_id')==op['function_id']]
    if {f['id'] for f in facts.values() if f['kind']=='function'}!={op['function_id']}:return []
    if {f['id'] for f in local if f['kind']=='guard'}!={r['guard_id'] for r in examples}:return []
    aliases={k for r in examples for k in r['evidence_ids']}
    if any(f['kind']=='operation' and f['id'] not in aliases
           and not (f['order']==op['order'] and f.get('expression')==op['expression']) for f in local):return []
    reads={s['id'] for f in local for s in _symbols(f.get('condition',f.get('expression',{}))) if s.get('role')=='state'}
    return sorted(f['id'] for f in facts.values() if f['kind']=='state_relation' and f.get('state_id') in reads)


def bound_check(packet, candidate):
    if candidate['category']!='SWC-104':return None
    facts={f['id']:f for f in _facts(packet,candidate)}
    operations=bindings(packet,candidate)['reported_operations']
    # A mixed or unlocated report requires checking its complete operation set.
    # This first verifier only grants proof authority to a single exact call.
    if len(operations)!=1:return None
    reports=[f for f in facts.values() if f['kind']=='report']
    if not reports or any(operations[0] not in r.get('direct_operation_ids',[]) for r in reports):
        return None
    operation=facts[operations[0]]
    check=operation.get('failure_check',{})
    if (operation.get('operation')!='external_call' or check.get('backend')!='slither'
            or check.get('scope')!='local_failure_continuation'):return None
    return operation


def resolved_predicate_dependencies(packet, candidate):
    """Known conditional values remove only those particular callee gaps."""
    operation=bound_check(packet,candidate)
    if operation is None:return set()
    check=operation['failure_check']
    if check.get('status') not in ('all_failure_paths_revert','not_proven'):return set()
    facts={f['id']:f for f in _facts(packet,candidate)};resolved=set()
    for row in check.get('predicate_values',[]):
        if not row['condition_values'] or any(type(v) is not bool for v in row['condition_values']):continue
        guard=facts.get(row['guard_id'],{})
        resolved.update(k for k in guard.get('condition_dependency_ids',[])
                        if facts.get(k,{}).get('kind')=='call_relation')
    return resolved


def failure_checks(packet, candidate):
    result=dict(blocking_proofs=result_guard_proofs(packet,candidate),unresolved_predicates=[],evaluations=[])
    operation=bound_check(packet,candidate)
    if operation is None:return result
    check=operation['failure_check']
    result['evaluations']=[dict(evidence_id=operation['id'],status=check.get('status'),backend='slither')]
    if check.get('status')=='all_failure_paths_revert':
        result['blocking_proofs']=[dict(rule='reported_failure_aborts',operation_id=operation['id'],
                                       evidence_ids=[operation['id']])]
    return result


def result_guard_local_effects(packet,candidate):
    """An exact false result skips every other effect of this complete body.

    Modifiers remain separate invocation contexts. This relation alone cannot
    establish complete failure handling when the entry has modifiers.
    """
    if candidate['category']!='SWC-104':return []
    facts={f['id']:f for f in _facts(packet,candidate)};bound=bindings(packet,candidate)
    operations=bound['reported_operations']
    if len(operations)!=1:return []
    oid=operations[0];op=facts[oid];entry=facts.get(op.get('function_id'),{})
    reports=[f for f in facts.values() if f['kind']=='report']
    if not reports or any(oid not in r.get('direct_operation_ids',[]) for r in reports):return []
    if (entry.get('function_kind')!='function' or entry.get('visibility') not in ('public','external')
            or entry.get('body_shape')!='if_chain' or type(entry.get('modifier_count')) is not int
            or op.get('indexing_mode')!='ast' or op.get('operation')!='external_call'):return []
    local=[f for f in facts.values() if f.get('function_id')==entry['id']]
    ops=[f for f in local if f['kind']=='operation']
    if [r['indexed_operation_count'] for r in candidate.get('operation_inventory',[])
        if r['function_id']==entry['id']]!=[len(ops)]:return []
    if any(f['kind']=='control_transfer' for f in local):return []
    if any(f.get('missing_kind') in ('unresolved_control_flow','expression_structure_unknown')
           and entry['id'] in f.get('related_ids',[]) for f in facts.values()):return []
    if not any(f['kind']=='call_relation' and f.get('order')==op['order']
        and f.get('binding_basis')=='compiler_ast' and f.get('resolution')=='external_boundary'
        and f.get('external_boundary',{}).get('failure_reporting')=='success_flag' for f in local):return []
    def pure(value):
        if not isinstance(value,dict):return False
        kind=value.get('kind')
        if kind in ('symbol','builtin','literal'):return True
        if kind=='index':return pure(value.get('base')) and pure(value.get('index'))
        if kind=='member':return pure(value.get('base'))
        if kind=='binary':return bool(value.get('operands')) and all(pure(x) for x in value['operands'])
        if kind=='unary' and value.get('operator') in ('!','~','+','-'):return pure(value.get('operand'))
        return False
    path=op.get('control_path')
    if not isinstance(path,list) or any(x.get('branch')!='true_branch'
        or not pure(facts.get(x['guard_id'],{}).get('condition')) for x in path):return []
    for guard in local:
        if (guard.get('guard_kind')!='if' or guard.get('condition')!=op.get('expression')
                or guard.get('control_path')!=path or not any(r.get('operation_id')==oid
                    and r.get('source_order')=='overlaps' and r.get('scope_relation')=='encloses_risk_syntax'
                    for r in guard.get('operation_relations',[]))):continue
        success=[*path,dict(guard_id=guard['id'],branch='true_branch')]
        others=[f for f in ops if f['id']!=oid]
        if not others or any(f.get('control_path',[])[:len(success)]!=success for f in others):continue
        # Dependencies outside this branch may hide effects in a condition.
        if any(f['kind']=='call_relation' and f.get('order')!=op['order']
            and f.get('control_path',[])[:len(success)]!=success for f in local):continue
        return [dict(rule='reported_failure_skips_local_effects',operation_id=oid,
            evidence_ids=[entry['id'],oid,guard['id']],
            condition='This exact result controls the if. False skips every other effect of the complete function body. '
                      'Modifier effects and continuations must be checked separately.')]
    return []


def result_guard_proofs(packet,candidate):
    """Promote a complete local-body relation only for a modifier-free entry."""
    facts={f['id']:f for f in _facts(packet,candidate)}
    rows=result_guard_local_effects(packet,candidate)
    if not rows or any(facts[row['evidence_ids'][0]].get('modifier_count')!=0 for row in rows):return []
    return [dict(row,rule='reported_failure_skips_effects',
        condition='This exact result controls the if. False skips every other effect of the complete modifier-free entry. '
                  'Failure is handled by skipping success effects; transaction revert is not required for this local property.')
        for row in rows]


def arithmetic_proofs(packet, candidate):
    if candidate['category']!='SWC-101':return []
    facts={f['id']:f for f in _facts(packet,candidate)}
    operations=bindings(packet,candidate)['reported_operations']
    reports=[f for f in facts.values() if f['kind']=='report']
    if not operations or not reports:return []
    if any(not r.get('operation_ids') or not set(r['operation_ids'])<=set(r.get('direct_operation_ids',[]))
           for r in reports):return []
    for oid in operations:
        check=facts[oid].get('arithmetic_check',{})
        if (check.get('backend')!='slither_z3' or check.get('status')!='all_values_in_range'
                or check.get('scope')!='entry_arithmetic_range'):return []
    return [dict(rule='reported_arithmetic_in_range',operation_id=oid,evidence_ids=[oid]) for oid in operations]


def reentry_checks(packet,candidate):
    if candidate['category']!='SWC-107':return []
    facts={f['id']:f for f in _facts(packet,candidate)}
    operations=bindings(packet,candidate)['reported_operations']
    reports=[f for f in facts.values() if f['kind']=='report']
    if not operations or not reports:return []
    if any(not r.get('operation_ids') or not set(r['operation_ids'])<=set(r.get('direct_operation_ids',[])) for r in reports):return []
    for oid in operations:
        check=facts[oid].get('reentry_check',{})
        if (check.get('backend')!='slither_z3' or check.get('status')!='protected'
                or check.get('scope')!='ether_repeat_withdrawal'):return []
    # Exact location does not identify the report's reentry subtype. These are
    # scoped native facts, never mandatory refutations of generic SWC107.
    return [dict(operation_id=oid,evidence_ids=[oid],scope='ether_repeat_withdrawal',
                 protection_kind=facts[oid]['reentry_check']['protection_kind']) for oid in operations]
