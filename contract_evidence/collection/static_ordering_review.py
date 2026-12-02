"""Opt-in structural ordering questions for human review of compiler-bound Solidity."""
from collections import defaultdict
import re

from contract_evidence.source.alignment_scopes import verified_ast_context
from contract_evidence.source.semantic_dependencies import _type
from .authorization_review import _ref, _sender, _state
from .entry_review import _condition
from .review_evidence import _ReviewRelations


_INIT_NAMES = {'init','initialize','initialise','setup','setUp'}


def _sequence(fn, raw):
    """Only one locally resolved, parameterless modifier with a unique top-level placeholder."""
    body = fn['body']['statements']
    mods = fn.get('modifiers', [])
    if not mods:
        return body
    if len(mods) != 1 or mods[0].get('arguments'):
        return None
    mod = raw.get(mods[0].get('modifierName', {}).get('referencedDeclaration'), {})
    if mod.get('nodeType') != 'ModifierDefinition' or mod.get('virtual') or not mod.get('body'):
        return None
    stmts = mod['body']['statements']
    places = [j for j,s in enumerate(stmts) if s['nodeType'] == 'PlaceholderStatement']
    if len(places) != 1:
        return None
    j = places[0]
    return [*stmts[:j], *body, *stmts[j+1:]]


def _params(fn):
    return {p['id'] for p in fn['parameters']['parameters']}


def _assignment(stmt):
    op = stmt.get('expression', {})
    return op if stmt['nodeType'] == 'ExpressionStatement' and op.get('nodeType') == 'Assignment' else None


def _simple(expr):
    kind = expr.get('nodeType')
    if kind in ('Identifier', 'Literal') or _sender(expr):
        return True
    if kind == 'IndexAccess':
        return _simple(expr.get('baseExpression', {})) and _simple(expr.get('indexExpression', {}))
    if kind == 'BinaryOperation' and not expr.get('function'):
        return _simple(expr['leftExpression']) and _simple(expr['rightExpression'])
    return False


def _passive(stmt):
    return (stmt['nodeType'] == 'EmitStatement' and all(_simple(a) for a in stmt['eventCall']['arguments'])
            or stmt['nodeType'] == 'Return' and (stmt.get('expression') or {}).get('nodeType') == 'Literal')


def _allowance_key(lhs, params, raw):
    inner = lhs.get('baseExpression', {})
    if lhs['nodeType'] != 'IndexAccess' or inner.get('nodeType') != 'IndexAccess':
        return None
    slot = _state(inner.get('baseExpression', {}),raw)
    if slot is None or not re.fullmatch(r'mapping\(address => mapping\(address => uint\d+\)\)',_type(raw[slot])):
        return None
    first,second = inner['indexExpression'],lhs['indexExpression']
    for owner,spender,mode in ((first,second,'replace'),(second,first,'debit')):
        if _sender(owner) and _type(spender) in ('address','address payable') and _ref(spender) in params:
            return slot, _ref(spender), mode
    return None


def _allowance(fn, stmts, view):
    # Replace must be unconditional. A debit may coexist with plain guards and writes to
    # other resolved slots, as in a balance update in a transfer function.
    params = _params(fn)
    candidates = []
    extra = []
    for j,stmt in enumerate(stmts):
        if _passive(stmt):
            if stmt['nodeType']=='Return' and j != len(stmts)-1:
                return None
            continue
        op = _assignment(stmt)
        if not op:
            cond = _condition(stmt)
            if cond and _simple(cond):
                extra.append(None)
                continue
            return None
        lhs, rhs = op['leftHandSide'], op['rightHandSide']
        key = _allowance_key(lhs,params,view.raw)
        if key is None:
            target = view.writable(op)
            if not view.state(target) or not _simple(lhs) or not _simple(rhs):
                return None
            extra.append(target)
            continue
        slot,who,mode = key
        operand = rhs
        if mode=='debit' and op['operator']=='=' and rhs.get('operator')=='-' and not rhs.get('function'):
            if _allowance_key(rhs['leftExpression'],params,view.raw)!=key:
                return None
            operand = rhs['rightExpression']
        elif op['operator'] != ('=' if mode=='replace' else '-='):
            return None
        if _ref(operand) not in params or not re.fullmatch(r'uint\d+',_type(lhs)) or _type(operand)!=_type(lhs):
            return None
        candidates.append((slot,mode,op))
    if len(candidates)!=1:
        return None
    slot,mode,op = candidates[0]
    if (mode=='replace' and extra) or slot in extra:
        return None
    return slot,mode,op


def _zero(expr):
    return (expr.get('kind') == 'typeConversion' and _type(expr) in ('address','address payable')
            and len(expr.get('arguments', [])) == 1 and expr['arguments'][0].get('nodeType') == 'Literal'
            and expr['arguments'][0].get('value') == '0')


def _initial_condition(stmt, raw):
    cond = _condition(stmt)
    if not cond:
        return None
    positive = stmt['nodeType'] == 'ExpressionStatement'
    target = cond.get('subExpression', {}) if cond.get('operator') == '!' and positive else cond if not positive else {}
    slot = _state(target,raw)
    if slot is not None and _type(target) == 'bool':
        return slot,cond,'flag'
    if cond.get('nodeType') == 'BinaryOperation' and cond.get('operator') == ('==' if positive else '!='):
        left,right=cond['leftExpression'],cond['rightExpression']
        for state,z in ((left,right),(right,left)):
            slot = _state(state,raw)
            if slot is not None and _type(state) in ('address','address payable') and _zero(z):
                return slot,cond,'empty_address'
    return None


def _initializations(fn, stmts, view, consumers):
    if fn['name'] not in _INIT_NAMES:
        return
    checks, writes = [], []
    for j,stmt in enumerate(stmts):
        test = _initial_condition(stmt,view.raw)
        if test:
            checks.append((j,*test))
        elif _passive(stmt):
            if stmt['nodeType'] == 'Return' and j != len(stmts)-1:
                return
        else:
            op = _assignment(stmt)
            if not op or op['operator'] != '=':
                return  # Includes additional authorization, opaque helper calls and protecting branches.
            slot = _state(op['leftHandSide'],view.raw)
            value = op['rightHandSide']
            if slot is None or not (_ref(value) in _params(fn) or _sender(value) or value['nodeType']=='Literal'):
                return
            writes.append((j,slot,op,value))
    if len(checks) != 1:
        return
    gate,latch,condition,kind = checks[0]
    if view.raw[latch].get('value') or any(j<gate for j,_,_,_ in writes):
        return
    contract = view.raw.get(fn.get('scope'),{})
    # Initial state established in a constructor or an unknown base cannot be inferred from this entry.
    for base in contract.get('linearizedBaseContracts', [contract.get('id')]):
        base_def = view.raw.get(base,{})
        if not base_def or any(n.get('nodeType') == 'FunctionDefinition'
                and (n.get('isConstructor') or n.get('kind')=='constructor')
                and (n.get('body') or {}).get('statements') for n in base_def.get('nodes',[])):
            return
    latch_writes = [w for w in writes if w[1] == latch]
    if len(latch_writes) != 1:
        return
    _,_,closing,value = latch_writes[0]
    if kind == 'flag' and not (value['nodeType']=='Literal' and value.get('value')=='true'):
        return
    if kind == 'empty_address' and not _sender(value):
        return  # A formal address can be zero and leave this gate open.
    for _,slot,op,val in writes:
        uses=consumers.get((fn.get('scope'),slot), ())
        other=next(((role,n) for owner,role,n in uses if owner!=fn['id']),None)
        if other and (_sender(val) or _ref(val) in _params(fn)):
            yield op,[('initial_state_condition',condition),('gate_state_update',closing),other]


def _consumers(entries, view):
    uses = defaultdict(list)
    for fn in entries:
        path=(fn,fn,None)
        for op in view.tree(fn['body']):
            external=view.external(op)
            if external:
                target=_state(external.get('receiver') or {},view.raw)
                if target is not None and external['role']=='typed_effect':
                    uses[fn.get('scope'),target].append((fn['id'],'configured_call_target',op))
            if (not external or external['role'] in ('staticcall','typed_read')) and not view.state(view.writable(op)):
                continue
            _,_,conditions=view.guard_scope(path,op)
            for _,_,guard in conditions:
                if guard and guard.kind=='state':
                    uses[fn.get('scope'),guard.subject].append((fn['id'],'caller_check_on_initialized_state',guard.receipt))
    return uses


def ordering_review_chains(index, ctx, path, *, operations=None):
    """Yield bound review hypotheses. Optional archived operations restrict the allowed primaries."""
    if not isinstance(path,str) or not path or ctx != verified_ast_context(index):
        raise ValueError('Ordering review requires the matching source and compiler context')
    if ctx['root'].get('nodeType') != 'SourceUnit':
        return
    view=_ReviewRelations(index,ctx,path,{})
    allowed=None
    if operations is not None:
        allowed=set()
        for p in operations:
            bound=view.point(view.raw.get(p.get('ast_id')))
            if not bound or any(p.get(k)!=bound[k] for k in ('file','snapshot_id','compilation_id','start','end','quote','function_ast_id')):
                raise ValueError('Ordering operation inventory differs from the bound source')
            allowed.add(p['ast_id'])
    entries=[fn for _,fn,invocation in view.paths() if invocation is None and not fn.get('virtual')]
    uses=_consumers(entries,view) if any(fn['name'] in _INIT_NAMES for fn in entries) else {}
    grants, debits = defaultdict(list), defaultdict(list)
    found=[]
    for fn in entries:
        stmts=_sequence(fn,view.raw)
        if stmts is None:
            continue
        role=_allowance(fn,stmts,view)
        if role:
            slot,mode,op=role
            (grants if mode=='replace' else debits)[fn.get('scope'),slot].append((fn,op))
        for op,related in _initializations(fn,stmts,view,uses):
            found.append((fn,op,related,'public_initialization_selects_effective_configuration',
                          'A public initialization path closes a state gate and assigns a caller-chosen value used by another entry. Review who is intended to select it.'))
    for slot, replacements in grants.items():
        spending=debits.get(slot,[])
        if len(spending) == 1:
            for fn,op in replacements:
                other,use=spending[0]
                if other['id'] != fn['id']:
                    links=[('replacement_account_keys',op['leftHandSide']),('delegated_allowance_debit',use)]
                    found.append((fn,op,links,'allowance_replacement_and_delegated_debit',
                                  'One public entry replaces a caller-owned allowance. Another decrements the same mapping for the delegated caller. Review ordering of replacement and consumption.'))
    for fn,op,targets,rule,reason in sorted(found,key=lambda x:view.nodes[x[1]['id']]['start']):
        if allowed is not None and op['id'] not in allowed:
            continue
        primary=view.point(op)
        links=[];seen={op['id']}
        for role,target in targets:
            p=view.point(target)
            if p and p['ast_id'] not in seen:
                links.append(dict(p,role=role));seen.add(p['ast_id'])
        if primary and links:
            yield dict(primary,category='front_running',family='front_running',rule=rule,related_evidence=links,
                       entry_ast_id=fn['id'],core_function_ast_id=fn['id'],strength=0.8,
                       evidence_role='review_hypothesis',rationale=reason,static_vote=False)
