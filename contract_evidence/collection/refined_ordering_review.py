"""Additional source-bound operations for approval, first configuration, and mint ordering review."""
from collections import defaultdict
import re

from contract_evidence.source.alignment_scopes import verified_ast_context
from contract_evidence.source.semantic_dependencies import _type
from .authorization_review import _ref, _sender, _state
from .general_authority_review import _Principals
from .general_ordering_review import _Entry, _commitment_slots, _concrete_entry, _condition, _fully_located
from .review_evidence import _ReviewRelations
from .static_ordering_review import _allowance, _assignment, _consumers, _params, _passive, _sequence, _zero


_INIT = re.compile(r'^(?:initialize|initialise|init|set[Uu]p)(?:$|[_A-Z0-9])')


class _MintRelations(_ReviewRelations):
    # The previous authority review checks both totalSupply() and balanceOf(address)
    # on the same compiler-resolved token surface, including inherited interfaces.
    supply_interfaces = _Principals.supply_interfaces

    def external(self, op):
        external = super().external(op)
        if not external or external['role'] != 'typed_effect' or op.get('names'):
            return external
        member = op['expression']
        decl = self.raw.get(member.get('referencedDeclaration'), {})
        receiver = self.raw.get(_ref(member.get('expression') or {}), {})
        token = (receiver.get('typeName') or {}).get('referencedDeclaration')
        args = op['arguments']
        if (token in self.tokens and member.get('memberName') == 'mint' and decl.get('name') == 'mint'
                and decl.get('functionSelector') == '40c10f19' and len(args) == 2
                and [_type(p) for p in decl['parameters']['parameters']] == ['address', 'uint256']):
            return dict(external, role='typed_mint', asset=True, amount=args[1])
        return external


def _nonzero_param(cond, positive):
    if cond and cond.get('operator') == ('!=' if positive else '==') and not cond.get('function'):
        left, right = cond['leftExpression'], cond['rightExpression']
        for field, zero in ((left, right), (right, left)):
            if _zero(zero):
                return _ref(field)


def _approval(fn, stmts, view):
    args = fn['parameters']['parameters']
    if fn['name'] != 'approve' or [_type(p) for p in args] != ['address', 'uint256']:
        return
    remaining = []
    for stmt in stmts:
        cond = _condition(stmt, view.raw)
        if _nonzero_param(cond, stmt['nodeType'] == 'ExpressionStatement') == args[0]['id']:
            continue
        if stmt['nodeType'] == 'Return' and (stmt.get('expression') or {}).get('value') != 'true':
            return
        remaining.append(stmt)
    replacement = _allowance(fn, remaining, view)
    if replacement and replacement[1] == 'replace':
        op = replacement[2]
        if _ref(op['rightHandSide']) == args[1]['id']:
            yield op, [('owner_and_spender_ledger', op['leftHandSide'])]


def _initial_gate(stmt, raw):
    cond = _condition(stmt, raw)
    if not cond:
        return
    positive = stmt['nodeType'] == 'ExpressionStatement'
    if cond.get('operator') == '!' and not cond.get('function'):
        field, expected = cond['subExpression'], not positive
    else:
        field, expected = cond, positive
    slot = _state(field, raw)
    if slot is not None and _type(field) == 'bool' and not expected:
        return slot, cond, 'flag'
    if cond.get('operator') == ('==' if positive else '!=') and not cond.get('function'):
        left, right = cond['leftExpression'], cond['rightExpression']
        for field, zero in ((left,right), (right,left)):
            slot = _state(field, raw)
            if slot is not None and _zero(zero):
                return slot, cond, 'address'


def _initializer(fn, stmts, view, all_writes, consumers):
    gate = None
    nonzero, writes = set(), {}
    for i, stmt in enumerate(stmts):
        candidate = _initial_gate(stmt, view.raw)
        if candidate:
            if gate or writes:
                return
            gate = candidate
            continue
        formal = _nonzero_param(_condition(stmt, view.raw), stmt['nodeType'] == 'ExpressionStatement')
        if formal in _params(fn) and not writes:
            nonzero.add(formal)
            continue
        if _passive(stmt):
            if stmt['nodeType'] == 'Return' and i != len(stmts) - 1:
                return
            continue
        op = _assignment(stmt)
        if not op or op['operator'] != '=':
            return
        lhs, rhs = op['leftHandSide'], op['rightHandSide']
        slot, principal = _state(lhs, view.raw), rhs
        if lhs['nodeType'] == 'IndexAccess' and _type(lhs) == 'bool' and rhs.get('kind') == 'bool' and rhs.get('value') == 'true':
            slot, principal = _state(lhs['baseExpression'], view.raw), lhs.get('indexExpression') or {}
            if not (_sender(principal) or _ref(principal) in _params(fn)):
                return
        if slot is None or slot in writes or not (_ref(principal) in _params(fn) or _sender(principal) or principal['nodeType']=='Literal'):
            return
        writes[slot] = (op,principal)
    evidence = []
    if gate:
        contract = view.raw.get(fn['scope'], {})
        for parent_id in contract.get('linearizedBaseContracts', [fn['scope']]):
            parent = view.raw.get(parent_id)
            if not parent or any((item.get('kind') == 'constructor' or item.get('isConstructor'))
                                 and (item.get('body') or {}).get('statements') for item in parent.get('nodes', [])):
                return
        latch, guard, kind = gate
        closing = writes.get(latch, (None,None))[0]
        if not closing or view.raw[latch].get('value') or all_writes[latch] != {closing['id']}:
            return
        value = closing['rightHandSide']
        if kind == 'flag' and not (value.get('kind') == 'bool' and value.get('value') == 'true'):
            return
        if kind == 'address' and not (_sender(value) or _ref(value) in nonzero):
            return
        evidence = [('initial_state_condition', guard), ('gate_state_update', closing)]
    for slot, (op,principal) in writes.items():
        if _sender(principal) or _ref(principal) in _params(fn):
            uses = consumers.get((fn['scope'],slot), ())
            other = next(((role, n) for other_fn,role,n in uses if other_fn != fn['id']), None)
            if other:
                yield op, [*evidence, other], bool(gate)


def _row(view, fn, op, links, rule, why):
    primary = view.point(op)
    if not primary or not primary['concrete']:
        return
    related, seen = [], {op['id']}
    for role, node in links:
        point = view.point(node)
        if not point:
            return
        if node['id'] not in seen:
            related.append(dict(point,role=role))
            seen.add(node['id'])
    if related:
        return dict(primary, family='front_running', category='front_running', rule=rule,
                    entry_ast_id=fn['id'], core_function_ast_id=fn['id'], strength=.84,
                    rationale=why, related_evidence=related, related=related, admission_eligible=True,
                    evidence_role='review_hypothesis', static_vote=False)


def refined_ordering_sites(index, ctx, path):
    """Additional hypotheses for the three supported structures, bound to the primary source."""
    if ctx is None:
        return []
    if not isinstance(path,str) or not path or ctx != verified_ast_context(index):
        raise ValueError('Refined ordering review requires the matching compiler context and source')
    if ctx['root'].get('nodeType') != 'SourceUnit':
        return []
    view = _MintRelations(index, ctx, path, {})
    view.tokens = view.supply_interfaces()
    entries = []
    for fn in view.raw.values():
        if _concrete_entry(view, fn):
            stmts = _sequence(fn, view.raw)
            if stmts is not None and all(_fully_located(view, s) for s in stmts):
                entries.append((fn, stmts))
    rows = []
    initializers = [(fn, stmts) for fn,stmts in entries if _INIT.match(fn['name'])]
    consumers = _consumers([fn for fn,_ in entries], view) if initializers else {}
    if initializers or view.tokens:
        view.commitments = _commitment_slots(view)
        writers, mint_uses = defaultdict(list), []
        for fn, stmts in entries:
            entry = _Entry(view, fn)
            entry.scan(stmts)
            for slot,op in entry.writes:
                writers[fn['scope'],slot].append((fn['id'],op))
            for slot,op,read in entry.uses:
                external = view.external(op) or {}
                if initializers and len(slot)==1 and external.get('asset'):
                    consumers[fn['scope'],slot[0]].append((fn['id'],'configured_settlement',op))
                if external.get('role') == 'typed_mint':
                    mint_uses.append((fn,slot,op,read))
        for fn,slot,op,read in mint_uses:
            writer = next((w for owner,w in writers[fn['scope'],slot] if owner != fn['id']), None)
            if writer:
                rows.append(_row(view,fn,op,[('shared_state_read',read),('competing_state_write',writer)],
                                 'refined_shared_mint_settlement',
                                 'A separate ABI entry writes the same storage location that determines the typed token mint or its numeric operand.'))
    if initializers:
        writes = defaultdict(set)
        for op in view.raw.values():
            slot = view.writable(op)
            if view.state(slot):
                writes[slot].add(op['id'])
        for fn,stmts in initializers:
            for op,links,closes in _initializer(fn,stmts,view,writes,consumers):
                rule = 'refined_one_time_configuration' if closes else 'refined_public_configuration'
                why = ('The public initializer closes a resolved first-use gate and configures a separate ABI entry.'
                       if closes else 'The public initializer assigns a caller-chosen value used by a separate ABI entry. Review the intended ordering of configuration changes.')
                rows.append(_row(view,fn,op,links,rule,why))
    for fn, stmts in entries:
        for op, links in _approval(fn, stmts, view):
            rows.append(_row(view,fn,op,links,'refined_allowance_overwrite',
                             'The approve(address,uint256) entry directly replaces the allowance for its caller and the supplied spender.'))
    unique = {(r['ast_id'],r['rule']):r for r in rows if r is not None}
    return sorted(unique.values(),key=lambda r:(r['start'],r['rule']))
