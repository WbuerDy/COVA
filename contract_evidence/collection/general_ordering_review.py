"""Opt-in ordering review for competing writes and shared settlement in compact solc ASTs."""
from collections import defaultdict
from dataclasses import dataclass

from contract_evidence.compiler.compiler_builtins import hash_builtin_role
from contract_evidence.source.alignment_scopes import verified_ast_context
from contract_evidence.source.blind_spots.builtins import magic, native_identifier
from contract_evidence.source.semantic_dependencies import _type
from .authorization_review import _guard, _sender
from .general_authority_review import compiler_builtin
from .review_evidence import _ReviewRelations
from .static_ordering_review import _sequence


@dataclass
class Value:
    key: tuple
    # Versioned storage locations mapped to the exact expression that reads them.
    reads: dict


def _compound(tag, values):
    if any(v is None for v in values):
        return None
    return Value((tag, *(v.key for v in values)), {k: n for v in values for k, n in v.reads.items()})


def _location(view, node):
    kind = node.get('nodeType')
    if kind == 'Identifier':
        ref = view.ref(node)
        dec = view.raw.get(ref, {})
        if view.state(ref) and not dec.get('constant') and dec.get('mutability') != 'immutable':
            return (ref,)
    if kind == 'IndexAccess':
        base = _location(view, node['baseExpression'])
        key = node.get('indexExpression') or {}
        if base and key.get('nodeType') == 'Literal':
            return (*base, ('index', key.get('kind'), key.get('value'), key.get('subdenomination')))
    if kind == 'MemberAccess':
        base = _location(view, node['expression'])
        ref = node.get('referencedDeclaration')
        if base and view.raw.get(ref, {}).get('nodeType') == 'VariableDeclaration':
            return (*base, ('member', ref))


def _caller_digest(view, node):
    if (node.get('nodeType') == 'IndexAccess' and _type(node) == 'bytes32'
            and _sender(node.get('indexExpression') or {})):
        ref = view.ref(node.get('baseExpression'))
        if view.state(ref):
            return ref


def _fully_located(view, node):
    # Compact solc emits zero-width ParameterLists for absent returns. They do
    # not belong to the executable body or provide an operation coordinate.
    body = node.get('body') if node.get('nodeType') == 'FunctionDefinition' else node
    return (node.get('id') in view.nodes and body and body.get('id') in view.nodes
            and all(n['id'] in view.nodes for n in view.tree(body)))


def _concrete_entry(view, fn):
    if (fn.get('nodeType') != 'FunctionDefinition' or fn.get('virtual')
            or fn.get('visibility') not in ('public', 'external')
            or fn.get('stateMutability') in ('pure', 'view') or not _fully_located(view, fn)):
        return False
    if 'kind' in fn:
        return fn['kind'] == 'function'
    # solc 0.4 compact ASTs identify named functions and constructors separately.
    return fn.get('isConstructor') is False and bool(fn.get('name'))


def _commitment_slots(view):
    slots = set()
    for fn in view.raw.values():
        if not _concrete_entry(view, fn) or fn.get('modifiers'):
            continue
        body = _statements(fn.get('body'))
        if len(body) != 1:
            continue
        op = body[0].get('expression') or {}
        if op.get('nodeType') != 'Assignment' or op.get('operator') != '=':
            continue
        key = _caller_digest(view, op['leftHandSide'])
        args = {p['id'] for p in fn['parameters']['parameters'] if _type(p) == 'bytes32'}
        if key is not None and view.ref(op['rightHandSide']) in args:
            slots.add((fn['scope'], key))
    return slots


def _value(view, expr, env, versions):
    if not expr:
        return None
    kind = expr['nodeType']
    slot = _location(view, expr)
    if slot:
        version = (slot, versions.get(slot, 0), versions.get(None, 0))
        return Value(('storage', version), {version: expr})
    digest = _caller_digest(view, expr)
    if (digest is not None and (env['scope'], digest) in view.commitments
            and not versions.get((digest,)) and not versions.get(None)):
        return Value(('prior_digest', digest), {})
    if kind == 'Identifier':
        return env.get(view.ref(expr))
    if kind == 'Literal':
        return Value(('literal', expr.get('kind'), expr.get('value'), expr.get('subdenomination')), {})
    native = magic(view.builtins, expr)
    if native in ('block.timestamp', 'msg.sender', 'msg.value'):
        return Value((native,), {})
    if kind == 'Conditional':
        condition = _value(view, expr['condition'], env, versions)
        yes, no = (_value(view, expr[k], env, versions) for k in ('trueExpression', 'falseExpression'))
        if not condition:
            return None
        if condition.key[:2] == ('literal', 'bool'):
            return yes if condition.key[2] == 'true' else no
        if yes and no and yes.key == no.key:
            return yes
        condition = Value(condition.key, {ref: expr['condition'] for ref in condition.reads})
        return _compound('conditional', [condition, yes, no])
    if kind == 'BinaryOperation' and not expr.get('function'):
        lhs, rhs = (_value(view, expr[k], env, versions) for k in ('leftExpression', 'rightExpression'))
        op = expr['operator']
        zero = ('literal', 'number', '0', None)
        if lhs and rhs and op in ('*', '&') and zero in (lhs.key, rhs.key):
            return Value(zero, {})
        if lhs and rhs and lhs.key == rhs.key and op in ('-', '==', '!=', '>', '<', '>=', '<='):
            if op == '-':
                return Value(('literal', 'number', '0', None), {})
            return Value(('literal', 'bool', 'true' if op in ('==', '>=', '<=') else 'false', None), {})
        return _compound(op, [lhs, rhs])
    if kind == 'UnaryOperation' and expr.get('operator') in ('!', '~', '-') and not expr.get('function'):
        return _compound(expr['operator'], [_value(view, expr['subExpression'], env, versions)])
    if kind == 'FunctionCall':
        callee = expr['expression']
        if expr.get('kind') == 'typeConversion':
            tag = ('conversion', _type(expr))
        elif (native_identifier(view.builtins, callee, {'keccak256'}) == 'keccak256'
              or hash_builtin_role(callee, index=view.index) == 'keccak256'):
            tag = 'hash'
        elif (callee.get('nodeType') == 'MemberAccess' and callee.get('memberName') in ('encode', 'encodePacked')
              and callee['expression'].get('typeDescriptions', {}).get('typeIdentifier') == 't_magic_abi'):
            tag = ('abi', callee['memberName'])
        else:
            return None
        return _compound(tag, [_value(view, a, env, versions) for a in expr['arguments']])
    if kind == 'TupleExpression' and len(expr['components']) == 1:
        return _value(view, expr['components'][0], env, versions)


_INVERT = {'>': '<=', '<': '>=', '>=': '<', '<=': '>', '==': '!=', '!=': '=='}
_SWAP = {'>': '<', '<': '>', '>=': '<=', '<=': '>=', '==': '==', '!=': '!='}


def _guards(view, cond, positive, env, versions):
    op = cond.get('operator')
    if cond.get('function'):
        return []
    if cond['nodeType'] == 'UnaryOperation' and op == '!':
        return _guards(view, cond['subExpression'], not positive, env, versions)
    if cond['nodeType'] != 'BinaryOperation':
        return []
    if op == ('&&' if positive else '||'):
        return [g for side in ('leftExpression', 'rightExpression')
                for g in _guards(view, cond[side], positive, env, versions)]
    if op not in _INVERT:
        return []
    lhs, rhs = (_value(view, cond[side], env, versions) for side in ('leftExpression', 'rightExpression'))
    if lhs and rhs:
        return [(op if positive else _INVERT[op], lhs, rhs, cond)]
    return []


def _protects(gates, quantity, direction, read):
    for op, a, b, _ in gates:
        for cmp, value, limit in ((op, a, b), (_SWAP[op], b, a)):
            if limit.key[0] not in ('param', 'prior_digest'):
                continue
            if limit.key[0] == 'param' and value.key == ('block.timestamp',) and cmp in ('<', '<='):
                return True
            if (limit.key[0] == 'param' and quantity and read in quantity.reads
                    and value.key == quantity.key and cmp in direction):
                return True
            if cmp == '==' and value.key[0] == 'hash' and read in value.reads:
                # Hash must bind the actual storage value, not a predicate or a lossy derived amount.
                payload = value.key[1]
                bound = {('storage', read)}
                if quantity and read in quantity.reads:
                    bound.add(quantity.key)
                if payload[0] == ('abi', 'encode') and bound.intersection(payload[1:]):
                    return True
    return False


def _statements(body):
    return body.get('statements', [body]) if body else []


def _condition(stmt, raw):
    if stmt['nodeType'] == 'ExpressionStatement':
        expr = stmt['expression']
        if compiler_builtin(expr, {'require', 'assert'}, raw) and expr.get('arguments'):
            return expr['arguments'][0]
    if stmt['nodeType'] == 'IfStatement' and not stmt.get('falseBody'):
        body = _statements(stmt['trueBody'])
        if len(body) == 1 and (body[0]['nodeType'] == 'RevertStatement' or
                compiler_builtin(body[0].get('expression') or {}, {'revert'}, raw)):
            return stmt['condition']


def _flatten(statements):
    # A lexical block changes the scope of declaration IDs, not control flow.
    # Solc has already bound every use to its own declaration.
    for stmt in statements:
        if stmt['nodeType'] in ('Block', 'UncheckedBlock'):
            yield from _flatten(stmt['statements'])
        else:
            yield stmt


def _caller_value(key):
    if key[0] in ('param', 'msg.sender', 'msg.value'):
        return True
    if key[0] in ('+', '-', '*', '/', '%', '**', '&', '|', '^', '<<', '>>') or (
            isinstance(key[0], tuple) and key[0][0] == 'conversion'):
        return any(_caller_value(child) for child in key[1:])
    return False


def _arm_effect(view, arm, env, versions):
    statements = list(_flatten(_statements(arm)))
    if not statements:
        return ('empty',)
    if len(statements) == 1:
        op = statements[0].get('expression') or {}
        if op.get('nodeType') == 'Assignment' and op.get('operator') == '=':
            lhs = op['leftHandSide']
            slot = _location(view, lhs)
            if not slot and lhs.get('nodeType') == 'IndexAccess':
                base = _location(view, lhs['baseExpression'])
                index = _value(view, lhs.get('indexExpression'), env, versions)
                if base and index and index.key[0] in ('msg.sender', 'param'):
                    slot = (*base, ('index', index.key))
            value = _value(view, op['rightHandSide'], env, versions)
            if slot and value:
                return ('write', slot, value.key)
        transfer = view.external(op)
        if transfer and transfer['asset'] and not op.get('names'):
            actuals = [transfer['receiver'], transfer['amount'], *op.get('arguments', [])]
            values = [_value(view, item, env, versions) for item in actuals]
            if all(values):
                callee = op.get('expression') or {}
                return (transfer['role'], callee.get('referencedDeclaration'), *(v.key for v in values))


def _restricted(gates):
    for op, lhs, rhs, _ in gates:
        if op == '==' and any(a.key == ('msg.sender',) and b.key[0] == 'storage'
                              for a, b in ((lhs, rhs), (rhs, lhs))):
            return True
    return False


def _solvency_check(check, gates, version, quantity):
    for op, lhs, rhs, cond in gates:
        if cond['id'] != check['id']:
            continue
        for cmp, reserve, required in ((op, lhs, rhs), (_SWAP[op], rhs, lhs)):
            if cmp in ('>=', '>') and reserve.key == ('storage', version) and required.key == quantity.key:
                return True
    return False


class _Entry:
    def __init__(self, view, fn):
        self.view, self.fn = view, fn
        self.writes, self.uses = [], []

    def scan(self, statements):
        params = {p['id']: Value(('param', p['id']), {}) for p in self.fn['parameters']['parameters']}
        params['scope'] = self.fn['scope']
        self._block(statements, params, {}, [], [], set())

    def _block(self, statements, env, versions, gates, branches, debits):
        statements = list(_flatten(statements))
        if any(s['nodeType'] == 'RevertStatement' or
               (s['nodeType'] == 'ExpressionStatement' and compiler_builtin(
                   s['expression'], {'revert'}, self.view.raw)) for s in statements):
            return
        start_writes, start_uses = len(self.writes), len(self.uses)
        for offset, stmt in enumerate(statements):
            kind = stmt['nodeType']
            cond = _condition(stmt, self.view.raw)
            if cond:
                condition_value = _value(self.view, cond, env, versions)
                rejected = 'true' if kind == 'IfStatement' else 'false'
                if condition_value and condition_value.key[:3] == ('literal', 'bool', rejected):
                    del self.writes[start_writes:]
                    del self.uses[start_uses:]
                    return
                guard = _guard(stmt, self.view.raw)
                if guard and guard.kind in ('state', 'signature'):
                    return
                check = _guards(self.view, cond, kind != 'IfStatement', env, versions)
                if _restricted(check):
                    return
                positive = kind != 'IfStatement'
                subject = cond
                if cond.get('operator') == '!':
                    subject, positive = cond['subExpression'], not positive
                if (positive and subject.get('nodeType') == 'IndexAccess' and _type(subject) == 'bool'
                        and self.view.state(self.view.lvalue(subject)) and _sender(subject.get('indexExpression') or {})):
                    return
                gates = [*gates, *check]
                # A terminal assignment immediately following a reverting guard
                # has the same success-side dependency as an explicit one-arm if.
                final_write = offset + 2 == len(statements) and (
                    statements[-1].get('expression') or {}).get('nodeType') == 'Assignment'
                branches = [*branches, (cond, condition_value, final_write)]
                continue
            if kind == 'IfStatement':
                test = stmt['condition']
                # Identical effects in both arms give no control-dependence witness.
                arms = [stmt.get('trueBody'), stmt.get('falseBody')]
                effects = [_arm_effect(self.view, arm, env, versions) for arm in arms]
                different = all(e is not None for e in effects) and effects[0] != effects[1]
                condition_value = _value(self.view, test, env, versions)
                nested = branches if arms[1] and not different else [*branches, (test, condition_value, True)]
                for positive, arm in zip((True, False), arms):
                    if arm:
                        impossible = 'false' if positive else 'true'
                        if condition_value and condition_value.key[:3] == ('literal', 'bool', impossible):
                            continue
                        extra = _guards(self.view, test, positive, env, versions)
                        if not _restricted(extra):
                            self._block(_statements(arm), env.copy(), versions.copy(), gates + extra, nested, debits.copy())
                # Forget ambiguous reaching assignments at the join. Branch-local checks do not dominate it.
                for arm in filter(None, arms):
                    for node in self.view.tree(arm):
                        if node['nodeType'] in ('Assignment', 'UnaryOperation'):
                            ref = self.view.writable(node)
                            if ref is not None:
                                env.pop(ref, None)
                                if self.view.state(ref):
                                    versions[None] = stmt['id']
                        if node['nodeType'] == 'FunctionCall' and _value(self.view, node, env, versions) is None:
                            versions[None] = stmt['id']
                continue
            if kind == 'VariableDeclarationStatement':
                decls = stmt.get('declarations') or []
                expr = stmt.get('initialValue')
                val = _value(self.view, expr, env, versions)
                if len(decls) == 1 and decls[0] and val:
                    env[decls[0]['id']] = val
                if expr and val is None:
                    versions[None] = stmt['id']
                continue
            if kind == 'EmitStatement':
                if any(_value(self.view, arg, env, versions) is None for arg in stmt['eventCall']['arguments']):
                    return
                continue
            if kind != 'ExpressionStatement':
                return
            op = stmt['expression']
            if op['nodeType'] == 'Assignment':
                self._assignment(op, env, versions, gates, branches, debits)
                continue
            if op['nodeType'] == 'UnaryOperation' and op['operator'] in ('++', '--', 'delete'):
                target = op['subExpression']
                slot = _location(self.view, target)
                if slot:
                    self.writes.append((slot, op))
                    versions[slot] = op['id']
                else:
                    env.pop(self.view.ref(target), None)
                continue
            ext = self.view.external(op)
            if not ext or not ext.get('asset'):
                return
            following = statements[offset + 1] if offset + 1 < len(statements) else None
            self._settlement(op, ext, env, versions, gates, branches, debits, following)
            versions[None] = op['id']

    def _assignment(self, op, env, versions, gates, branches, debits):
        lhs, rhs = op['leftHandSide'], op['rightHandSide']
        val = _value(self.view, rhs, env, versions)
        slot = _location(self.view, lhs)
        target = self.view.lvalue(lhs)
        if op['operator'] == '=' and self.view.state(target) and val:
            if not val.reads and (_caller_value(val.key) or val.key[0] == 'literal' and _type(rhs) == 'bool'):
                for cond, control, local_choice in branches:
                    if control:
                        for version in control.reads:
                            if version[0] == slot or (local_choice and version[0][0] != target):
                                self._use(op, version, cond, None, (), gates)
            if val.key[0] == 'conditional' and any(_caller_value(k) for k in val.key[2:]):
                for version, node in val.reads.items():
                    parent = self.view.raw.get(self.view.nodes[node['id']].get('parent_id'), {})
                    if parent.get('nodeType') == 'Conditional' and parent['condition']['id'] == node['id']:
                        self._use(op, version, node, None, (), gates)
        if slot:
            prior = _value(self.view, lhs, env, versions)
            if val and val.key != prior.key:
                self.writes.append((slot, op))
            if op['operator'] == '-=' and val:
                for key in prior.reads:
                    debits.add((key, val.key))
            if op['operator'] == '=' and val:
                for version, node in val.reads.items():
                    if version[0] == slot and val.key[0] in ('/', '%', '**', '-', '*'):
                        # Scalar +/- or multiplicative bookkeeping updates by independent deltas commute.
                        self_read = ('storage', version)
                        if ((val.key[0] == '-' and val.key[1] == self_read) or
                                (val.key[0] == '*' and self_read in val.key[1:])):
                            continue
                        self._use(op, version, node, None, None, gates)
            versions[slot] = op['id']
        else:
            ref = self.view.ref(lhs)
            base = self.view.lvalue(lhs)
            if self.view.state(base):
                versions[(base,)] = op['id']
                versions[None] = op['id']
            if ref is not None:
                if op['operator'] == '=' and val:
                    env[ref] = val
                else:
                    env.pop(ref, None)
        if val is None:
            versions[None] = op['id']

    def _settlement(self, op, ext, env, versions, gates, branches, debits, following):
        # Native payouts and ERC20 transfer are outflows. transferFrom can instead charge the sender.
        callee = op['expression']
        args = op.get('arguments', [])
        inbound = len(args) == 3 and self.view.raw.get(callee.get('referencedDeclaration'), {}).get('functionSelector') == '23b872dd'
        amount = ext['amount']
        if op.get('names'):
            return  # Named actuals are not in declaration order.
        value = _value(self.view, amount, env, versions)
        if inbound and _value(self.view, args[0], env, versions) != Value(('msg.sender',), {}):
            direction = ()
        else:
            direction = ('<', '<=') if inbound else ('>', '>=')
        if value:
            for version, node in value.reads.items():
                self._use(op, version, node, value, direction, gates)
            balance_debits = set(debits)
            if following:
                subsequent = following.get('expression') or {}
                if subsequent.get('nodeType') == 'Assignment' and subsequent.get('operator') == '-=':
                    reserve = _value(self.view, subsequent['leftHandSide'], env, versions)
                    debit = _value(self.view, subsequent['rightHandSide'], env, versions)
                    if reserve and reserve.key[0] == 'storage' and debit:
                        balance_debits.add((reserve.key[1], debit.key))
            for cond, control, _ in branches:
                if control:
                    for version in control.reads:
                        if ((version, value.key) not in balance_debits
                                or not _solvency_check(cond, gates, version, value)):
                            self._use(op, version, cond, value, direction, gates)

    def _use(self, op, read, witness, quantity, direction, gates):
        if not read[1] and not _protects(gates, quantity, direction, read):
            self.uses.append((read[0], op, witness))


def general_ordering_sites(index, ctx, path):
    """Yield bound hypotheses for same-contract, distinct ABI entries sharing an exact storage location."""
    if not isinstance(path, str) or not path or ctx != verified_ast_context(index):
        raise ValueError('Ordering review requires matching source and compiler context')
    if not ctx or (ctx.get('root') or {}).get('nodeType') != 'SourceUnit':
        return
    view = _ReviewRelations(index, ctx, path, {})
    view.commitments = _commitment_slots(view)
    writes, uses = defaultdict(list), []
    for fn in view.raw.values():
        if not _concrete_entry(view, fn):
            continue
        statements = _sequence(fn, view.raw)
        if statements is None or any(not _fully_located(view, stmt) for stmt in statements):
            continue
        entry = _Entry(view, fn)
        entry.scan(statements)
        for slot, op in entry.writes:
            writes[fn['scope'], slot].append((fn['id'], op))
        uses.extend((fn, slot, op, witness) for slot, op, witness in entry.uses)
    seen = set()
    for fn, slot, primary, witness in uses:
        key = (primary['id'], slot)
        if key in seen:
            continue
        writer = next((op for owner, op in writes[fn['scope'], slot] if owner != fn['id']), None)
        if writer is None:
            continue
        point, read_point, write_point = (view.point(node) for node in (primary, witness, writer))
        if not all((point, read_point, write_point)):
            continue
        seen.add(key)
        links = [dict(read_point, role='shared_state_read'),
                 dict(write_point, role='competing_state_write')]
        yield dict(point, family='front_running', category='front_running', rule='shared_state_ordering_dependency',
                   evidence_role='review_hypothesis', static_vote=False, strength=.84,
                   entry_ast_id=fn['id'], core_function_ast_id=fn['id'], related_evidence=links,
                   rationale='A distinct public entry changes the same resolved storage location used by this settlement or conditional overwrite. Review the intended ordering.')
