"""Opt-in, compiler-bound observations of numeric and cross-entry availability impacts."""
from collections import defaultdict

from contract_evidence.source.alignment_scopes import verified_ast_context
from contract_evidence.source.source_index import _ungroup_expression
from .modern_arithmetic_review import _ArithmeticReview, _already_fits, _constant, _integer


def _type(node):
    return ((node or {}).get('typeDescriptions') or {}).get('typeIdentifier') or ''


def _params(fn):
    return fn.get('parameters', {}).get('parameters', [])


def _require(expr):
    return (expr.get('arguments') or [{}])[0] if (
        expr.get('kind') == 'functionCall' and
        _type(expr.get('expression')).startswith(('t_function_require_', 't_function_assert_'))
    ) else {}


def _call_bindings(call, fn):
    # Named arguments can change order. Abstain instead of binding them positionally.
    args, params = call.get('arguments', []), _params(fn)
    if not call.get('names') and len(args) == len(params):
        return {p['id']: arg for p, arg in zip(params, args)}


def _exits(statement):
    kind = statement.get('nodeType')
    if kind in ('Return', 'RevertStatement', 'Throw', 'Break', 'Continue'):
        return True
    if kind in ('Block', 'UncheckedBlock'):
        return any(_exits(s) for s in statement.get('statements', []))
    if kind == 'IfStatement' and statement.get('falseBody'):
        return _exits(statement['trueBody']) and _exits(statement['falseBody'])
    if kind == 'ExpressionStatement':
        expr = statement.get('expression') or {}
        gate = _require(expr)
        return (_type(expr.get('expression')).startswith(('t_function_revert_', 't_function_selfdestruct_'))
                or gate.get('kind') == 'bool' and gate.get('value') == 'false')
    return False


def _constant_identity(node):
    left = node.get('leftExpression') or node.get('leftHandSide')
    right = node.get('rightExpression') or node.get('rightHandSide')
    if not left or not right:
        return False
    op = node.get('operator', '').rstrip('=')
    a, b = _constant(left), _constant(right)
    return ((op == '+' and 0 in (a, b)) or (op == '-' and b == 0) or
            (op == '*' and (a in (0, 1) or b in (0, 1))) or
            (op == '**' and (a in (0, 1) or b in (0, 1))))


class _Impact:
    def __init__(self, index, ctx, path):
        self.numeric = _ArithmeticReview(index, ctx, path)
        self.view = self.numeric.view
        self.raw = ctx['raw']
        self.paths = []
        self.calls = {}
        self.dead = set()
        for block in self.raw.values():
            if block.get('nodeType') not in ('Block', 'UncheckedBlock'):
                continue
            terminated = False
            for statement in block.get('statements', []):
                if terminated:
                    self.dead.update(n['id'] for n in self.view.tree(statement))
                else:
                    terminated = _exits(statement)
        complete = {}
        for entry, owner, call in self.view.paths():
            for fn in (entry, owner):
                if fn['id'] not in complete:
                    complete[fn['id']] = (fn['id'] in self.view.nodes and all(
                        n['id'] in self.view.nodes for n in self.view.tree(fn['body'])))
            if not complete[entry['id']] or not complete[owner['id']]:
                continue
            if entry.get('stateMutability') in ('view', 'pure') or any(
                    f['id'] in self.numeric.assembly_owners for f in (entry, owner)):
                continue
            if call:
                if call['id'] in self.dead or owner.get('modifiers') or _call_bindings(call, owner) is None:
                    continue
                self.calls[call['id']] = owner
            self.paths.append((entry, owner, call))

    def row(self, path, family, rule, primary, links, score, text, **metadata):
        entry, owner, call = path
        point = self.view.point(primary)
        if not point or not point['concrete']:
            return None
        related, seen = [], {point['ast_id']}
        for role, node in [*links, ('entry_to_helper', call)]:
            site = self.view.point(node)
            if node and not site:
                return None
            if site and site['ast_id'] not in seen:
                related.append(dict(site, role=role))
                seen.add(site['ast_id'])
        return dict(point, family=family, category=family, rule=rule, score=score, strength=score,
                    stage_source='structure', evidence_role='review_hypothesis', static_vote=False,
                    evidence_strength='strong' if score >= .8 else 'moderate',
                    entry_ast_id=entry['id'], core_function_ast_id=owner['id'], rationale=text,
                    mechanism=text, related=related, related_evidence=related, **metadata)

    def trace(self, expr, bindings, call, hops_left, seen=frozenset()):
        """Yield numeric value contributors and their exact internal edge, never arbitrary subtrees."""
        node = _ungroup_expression(expr)
        ident, kind = node.get('id'), node.get('nodeType')
        if ident not in self.view.nodes or ident in seen or len(seen) >= 48:
            return
        seen = seen | {ident}
        if kind == 'BinaryOperation' and not node.get('function') and _integer(node):
            left, right = _constant(node['leftExpression']), _constant(node['rightExpression'])
            op = node.get('operator')
            if (op in ('*', '&') and 0 in (left, right) or op == '%' and right in (-1, 1)
                    or op == '**' and right == 0):
                return
        yield node, call
        operands = []
        if kind == 'Identifier':
            ref = self.view.ref(node)
            if ref in bindings and not self.numeric.mutations.get(ref):
                yield from self.trace(bindings[ref], {}, call, False, seen)
                return
            value = self.numeric.definition(ref, node, {})
            if value:
                operands.append(value)
        elif kind == 'BinaryOperation' and _integer(node) and not node.get('function'):
            operands = [node['leftExpression'], node['rightExpression']]
        elif kind == 'UnaryOperation' and _integer(node) and not node.get('function'):
            operands = [node['subExpression']]
        elif kind == 'FunctionCall' and node.get('kind') == 'typeConversion' and _integer(node):
            operands = node['arguments']
        elif kind == 'FunctionCall' and hops_left and ident in self.calls:
            fn = self.calls[ident]
            statements = fn['body'].get('statements', [])
            if len(statements) == 1 and statements[0].get('nodeType') == 'UncheckedBlock':
                statements = statements[0].get('statements', [])
            # Explicit scalar return with no intervening control flow, assembly or dispatch.
            if (len(fn.get('returnParameters', {}).get('parameters', [])) != 1 or not statements or
                    statements[-1].get('nodeType') != 'Return' or not statements[-1].get('expression') or
                    any(s.get('nodeType') != 'VariableDeclarationStatement' for s in statements[:-1])):
                return
            yield from self.trace(statements[-1]['expression'], _call_bindings(node, fn), node, False, seen)
            return
        for operand in operands:
            yield from self.trace(operand, bindings, call, hops_left, seen)

    def library_binary(self, call):
        """Resolve a source-local pure library wrapper with a single built-in binary return."""
        member = call.get('expression') or {}
        fn = self.raw.get(member.get('referencedDeclaration'), {})
        if (call.get('kind') != 'functionCall' or call.get('names') or not _integer(call)
                or member.get('nodeType') != 'MemberAccess' or fn.get('stateMutability') != 'pure'
                or fn.get('visibility') != 'internal' or fn.get('modifiers')
                or self.raw.get(fn.get('scope'), {}).get('contractKind') != 'library'):
            return
        statements = (fn.get('body') or {}).get('statements', [])
        if len(statements) != 1 or statements[0].get('nodeType') != 'Return':
            return
        binary = _ungroup_expression(statements[0].get('expression') or {})
        if (binary.get('nodeType') != 'BinaryOperation' or binary.get('operator') not in ('/', '*')
                or binary.get('function') or _integer(binary) != _integer(call) or not self.view.point(binary)):
            return
        args, params = list(call.get('arguments', [])), _params(fn)
        if '$attached_to$' in _type(member):
            args.insert(0, member['expression'])
        if len(args) != 2 or len(params) != 2:
            return
        values = {param['id']: val for param, val in zip(params, args)}
        left, right = self.view.ref(binary['leftExpression']), self.view.ref(binary['rightExpression'])
        if left in values and right in values:
            return binary, values[left], values[right]

    def numeric_rows(self, path, sink, value):
        entry, fn, invoke = path
        bindings = _call_bindings(invoke, fn) if invoke else {}
        seen = set()
        for node, edge in self.trace(value, bindings, invoke, invoke is None):
            key = node['id'], (edge or {}).get('id')
            if key in seen:
                continue
            seen.add(key)
            links = [('consuming_effect', sink), ('internal_value_edge', edge)]
            if sink['id'] == node['id'] and self.view.state(self.view.writable(sink)):
                links.append(('persistent_state_target', sink.get('leftHandSide') or sink.get('subExpression')))
            if not _constant_identity(node) and next(self.numeric.unchecked(node), None):
                yield self.row(path, 'arithmetic', 'impact_unchecked_arithmetic', node, links, .80,
                               'An explicit unchecked integer operation supplies a persistent write or asset amount. '
                               'The reachable operand range is undetermined.')
            if node.get('kind') == 'typeConversion' and len(node.get('arguments', [])) == 1:
                arg = node['arguments'][0]
                src, dst = _integer(arg), _integer(node)
                if src and dst and not _already_fits(arg, dst):
                    sign, narrowing = src[0] != dst[0], src[1] > dst[1]
                    if narrowing or sign and (src[0] or src[1] >= dst[1]):
                        rule = 'impact_signedness_cast' if sign else 'impact_narrowing_cast'
                        yield self.row(path, 'arithmetic', rule, sink, [('integer_conversion', node),
                                       ('internal_value_edge', edge)], .80,
                                       'The stored value or asset amount depends on an explicit integer cast whose '
                                       'destination cannot represent all source values.', source_width=src[1],
                                       target_width=dst[1], source_signed=src[0], target_signed=dst[0])
            library = self.library_binary(node) if edge is None else None
            if library and library[0]['operator'] == '*':
                product, left, right = library
            elif node.get('operator') in ('*', '*=') and not node.get('function') and _integer(node):
                product = None
                left = node.get('leftExpression') or node.get('leftHandSide')
                right = node.get('rightExpression') or node.get('rightHandSide')
            else:
                continue
            for operand, scale in ((left, right), (right, left)):
                if not operand or not scale or _constant(scale) in (0, 1):
                    continue
                for div, div_edge, bridge in self.quotients(operand, path, edge):
                    division = self.library_binary(div) if div_edge is None else None
                    yield self.row(path, 'arithmetic', 'impact_divide_before_multiply', node,
                                   [('integer_division', div), ('consuming_effect', sink),
                                    ('internal_value_edge', div_edge or edge), ('library_multiplication', product),
                                    ('library_division', division[0] if division else None), ('quotient_binding', bridge)], .85,
                                   'A compiler-typed integer quotient supplies a multiplication operand whose '
                                   'result contributes to a persistent write or asset amount.')

    def quotients(self, operand, path, edge):
        # Recognize a quotient itself after resolving locals/formals/returns; do not convert
        # an unrelated division in an address, comparison or different call argument to evidence.
        _, _, invoke = path
        owner = self.view.point(operand)['function_ast_id']
        in_helper = edge and self.calls[edge['id']]['id'] == owner
        bindings = _call_bindings(edge, self.calls[edge['id']]) if in_helper else {}
        bridge = None
        for op, via in self.trace(operand, bindings, edge, not invoke and not edge):
            if op.get('nodeType') in ('Identifier', 'TupleExpression') or op['id'] in self.calls:
                if op.get('nodeType') == 'Identifier' and bridge is None:
                    bridge = op
                continue
            if op.get('kind') == 'typeConversion' and len(op.get('arguments', [])) == 1:
                source, target = _integer(op['arguments'][0]), _integer(op)
                if source and target and source[0] == target[0] and source[1] <= target[1]:
                    bridge = op
                    continue
            library = self.library_binary(op) if via is None else None
            if library and library[0]['operator'] == '/':
                if _constant(library[2]) not in (-1, 0, 1) and _constant(library[1]) != 0:
                    yield op, via, bridge
                return
            if (op.get('operator') == '/' and op.get('nodeType') == 'BinaryOperation' and
                    not op.get('function') and _integer(op) and _constant(op['rightExpression']) not in (-1, 0, 1)
                    and _constant(op['leftExpression']) != 0):
                yield op, via, bridge
            return

    def asset_amount(self, op):
        external = self.view.external(op) or {}
        if not external.get('asset'):
            return None
        names = op.get('names')
        if not names:
            return external.get('amount')
        # ERC20 transfer/transferFrom use the last *formal* parameter for the amount.
        # Named arguments need not occur in declaration order.
        member = op.get('expression') or {}
        if member.get('nodeType') == 'FunctionCallOptions':
            member = member.get('expression') or {}
        target = self.raw.get(member.get('referencedDeclaration'), {})
        if target.get('functionSelector') not in ('a9059cbb', '23b872dd'):
            return None
        formals = [p.get('name') for p in _params(target)]
        arguments = op.get('arguments', [])
        if (not formals or not all(formals) or len(set(names)) != len(formals) or
                len(arguments) != len(formals) or set(names) != set(formals)):
            return None
        return arguments[names.index(formals[-1])]

    def numeric_effects(self, path):
        for op in self.view.tree(path[1]['body']):
            if op['id'] in self.dead:
                continue
            if self.view.state(self.view.writable(op)) and _integer(op):
                # Do not include a mapping key or array subscript in the value written.
                yield from self.numeric_rows(path, op, op)
                if op.get('rightHandSide'):
                    yield from self.numeric_rows(path, op, op['rightHandSide'])
            else:
                amount = self.asset_amount(op)
                if amount:
                    yield from self.numeric_rows(path, op, amount)

    def array_slot(self, base):
        slot = self.view.ref(base)
        typ = _type(base)
        if self.view.state(slot) and typ.startswith('t_array$') and typ.endswith('$dyn_storage'):
            return slot

    def growing_slot(self, op):
        member = op.get('expression', {})
        if op.get('kind') == 'functionCall' and _type(member).startswith('t_function_arraypush_'):
            return self.array_slot(member.get('expression'))

    def phase_value(self, expr):
        if expr.get('kind') == 'bool':
            return expr['value'] == 'true'
        ref = expr.get('referencedDeclaration')
        if expr.get('nodeType') == 'MemberAccess' and self.raw.get(ref, {}).get('nodeType') == 'EnumValue':
            return ref

    def phase(self, expr):
        if expr.get('operator') in ('==', '!=') and not expr.get('function'):
            left, right = expr['leftExpression'], expr['rightExpression']
            for state, value in ((left, right), (right, left)):
                slot, bound = self.view.ref(state), self.phase_value(value)
                if self.view.state(slot) and bound is not None and _type(state) == _type(value):
                    return slot, bound, expr['operator'] == '=='
            return
        positive = True
        if expr.get('operator') == '!' and not expr.get('function'):
            positive, expr = False, expr['subExpression']
        slot = self.view.ref(expr)
        if self.view.state(slot) and _type(expr) == 't_bool':
            return slot, positive, True

    def simple_effect(self, expr):
        external = self.view.external(expr) or {}
        return self.view.state(self.view.writable(expr)) or external.get('role') in ('typed_effect', 'transfer')

    def loop_parts(self, loop):
        cond = loop.get('condition') or {}
        if (loop.get('nodeType') not in ('ForStatement', 'WhileStatement') or
                cond.get('operator') not in ('<', '<=', '>', '>=') or cond.get('function')):
            return
        counter, length = cond['leftExpression'], cond['rightExpression']
        if cond['operator'] in ('>', '>='):
            counter, length = length, counter
        bound_use = length
        if length.get('nodeType') == 'Identifier':
            length = self.numeric.definition(self.view.ref(length), length, {}) or {}
        ref = self.view.ref(counter)
        if (not _integer(counter) or self.raw.get(ref, {}).get('stateVariable') or
                length.get('nodeType') != 'MemberAccess' or length.get('memberName') != 'length' or
                length.get('referencedDeclaration') is not None):
            return
        slot = self.array_slot(length.get('expression'))
        if not slot or ref not in self.raw:
            return
        init = loop.get('initializationExpression')
        if init is None:
            siblings = self.numeric.parent(loop).get('statements', [])
            previous = next((i-1 for i, item in enumerate(siblings) if item is loop and i), None)
            init = siblings[previous] if previous is not None else {}
        decls = init.get('declarations') or []
        if (len(decls) != 1 or not decls[0] or decls[0]['id'] != ref or
                init.get('initialValue') and _constant(init['initialValue']) != 0):
            return
        body = loop['body']
        if any(n.get('nodeType') in ('Break', 'Continue', 'Return', 'RevertStatement', 'TryStatement',
                                     'ForStatement', 'WhileStatement', 'DoWhileStatement') for n in self.view.tree(body)):
            return
        step = [n for part in (body, loop.get('loopExpression')) for n in self.view.tree(part)
                if self.view.writable(n) == ref]
        if len(step) != 1:
            return
        step_op = step[0]
        if not (step_op.get('operator') == '++' or step_op.get('operator') == '+=' and
                _constant(step_op.get('rightHandSide', {})) == 1):
            return
        # A conditional body effect may execute on a subset of iterations. The enclosing
        # traversal still scales with the bound; abrupt termination or a caught call abstains.
        for item in self.view.tree(body):
            if item.get('nodeType') == 'ExpressionStatement' and (_exits(item) or _require(item.get('expression') or {})):
                return
        for item in self.view.tree(body):
            if item.get('nodeType') == 'ExpressionStatement':
                expr = item.get('expression') or {}
                if self.simple_effect(expr):
                    return slot, cond, expr, length if bound_use is not length else None

    def guarded_dependencies(self, path, statements):
        guards = []
        for i, statement in enumerate(statements):
            expr = statement.get('expression') or {}
            gate = _require(expr)
            phase = self.phase(gate)
            if phase:
                guards.append((*phase, expr))
                continue
            dependency, success_check, next_index = gate or expr, None, i + 1
            external = self.view.external(dependency) or {}
            enforced = external.get('role') in ('typed_effect', 'transfer') or (
                external.get('role') == 'send' and gate)
            if statement.get('nodeType') == 'VariableDeclarationStatement' and i+1 < len(statements):
                dependency = statement.get('initialValue') or {}
                first = (statement.get('declarations') or [None])[0] or {}
                success_check = statements[i+1].get('expression', {})
                external = self.view.external(dependency) or {}
                enforced = (external.get('role') in ('call', 'send', 'typed_effect') and
                            _type(first) == 't_bool' and self.view.ref(_require(success_check)) == first['id'])
                next_index += 1
            if guards and enforced:
                next_stmt = statements[next_index] if next_index < len(statements) else {}
                candidate = next_stmt.get('expression') or {}
                update = candidate if self.view.state(self.view.writable(candidate)) else None
                for guard in guards:
                    if path[2] and all(self.view.point(n)['function_ast_id'] != path[1]['id']
                                       for n in (guard[-1], dependency, update) if n):
                        continue
                    yield path, guard, dependency, update, success_check
            # A branch or a possible intervening side effect invalidates an ordered chain.
            if statement.get('nodeType') != 'VariableDeclarationStatement' or any(
                    n.get('nodeType') in ('FunctionCall', 'Assignment') for n in self.view.tree(statement)):
                guards.clear()

    def availability(self):
        growth, writers = defaultdict(list), defaultdict(list)
        loops, dependencies = [], []
        for path in self.paths:
            entry, fn, invoke = path
            if entry.get('modifiers') or fn.get('modifiers'):
                continue
            parents = [s for s in entry['body'].get('statements', []) if s['id'] not in self.dead]
            if invoke and not any(s.get('expression') is invoke for s in parents):
                continue
            statements = [s for s in fn['body'].get('statements', []) if s['id'] not in self.dead]
            straight = all(s.get('nodeType') in ('ExpressionStatement', 'VariableDeclarationStatement', 'EmitStatement')
                           for s in (*parents, *statements))
            linear = []
            for stmt in parents:
                if invoke and stmt.get('expression') is invoke:
                    linear.extend(statements)
                else:
                    linear.append(stmt)
            # A straight-line append may coexist with independent bookkeeping. Any other
            # call, branch, or write to the same collection makes the net growth uncertain.
            if straight:
                nodes = [n for st in linear for n in self.view.tree(st)]
                events = {s['eventCall']['id'] for s in linear if s.get('nodeType') == 'EmitStatement'
                          and _type((s.get('eventCall') or {}).get('expression')).startswith('t_function_event_')}
                # Guards depending solely on the current ABI inputs do not inspect collection
                # capacity. Unresolved calls or any persistent-state guard remain conservative.
                input_ids = {p['id'] for p in _params(entry) if not self.numeric.mutations.get(p['id'])}
                independent = set()
                for stmt in linear:
                    expr = stmt.get('expression') or {}
                    test = _require(expr)
                    if test and all(x.get('nodeType') in ('BinaryOperation', 'UnaryOperation', 'Literal', 'Identifier',
                                                          'TupleExpression') and not x.get('function') and
                                    (x.get('nodeType') != 'Identifier' or self.view.ref(x) in input_ids)
                                    for x in self.view.tree(test)) and input_ids & self.view.refs(test, aliases=False):
                        independent.add(expr['id'])
                calls = [n for n in nodes if n.get('kind') == 'functionCall'
                         and n['id'] not in events and n['id'] not in independent]
                if len(calls) == 1:
                    push = calls[0]
                    slot = self.growing_slot(push)
                    if (slot and any(st.get('expression') is push for st in statements) and
                            not any(self.view.writable(n) == slot for n in nodes)):
                        growth[slot].append((path, push))
            dependencies.extend(self.guarded_dependencies(path, linear))
            for statement in statements:
                expr = statement.get('expression') or {}
                loop = self.loop_parts(statement)
                if loop:
                    loops.append((path, *loop))
                lhs, rhs = expr.get('leftHandSide', {}), expr.get('rightHandSide', {})
                slot = self.view.ref(lhs)
                if (straight and expr.get('operator') == '=' and (_type(lhs) == 't_bool' or _type(lhs).startswith('t_enum$'))
                        and self.view.state(slot)
                        and sum(self.view.writable(n) == slot for st in linear for n in self.view.tree(st)) == 1
                        and not any(n.get('nodeType') == 'FunctionCall' and n.get('kind') == 'functionCall'
                                    for st in linear for n in self.view.tree(st))):
                    value = rhs
                    if invoke and self.view.ref(rhs) in _call_bindings(invoke, fn):
                        if not self.numeric.mutations.get(self.view.ref(rhs)):
                            value = _call_bindings(invoke, fn)[self.view.ref(rhs)]
                    literal = self.phase_value(value)
                    if literal is not None:
                        writers[slot].append((path, expr, literal))
                    elif (self.view.ref(value) in {p['id'] for p in _params(entry)} and
                          not self.numeric.mutations.get(self.view.ref(value))):
                        writers[slot].append((path, expr, None))
        for path, slot, cond, effect, length in loops:
            for writer, push in growth[slot]:
                if writer[0]['id'] != path[0]['id'] and writer[0]['scope'] == path[0]['scope']:
                    yield self.row(path, 'denial_of_service', 'cross_entry_dynamic_array_work', cond,
                                   [('array_growth', push), ('loop_effect', effect), ('resolved_length', length),
                                    ('growth_helper_call', writer[2])],
                                   .82, 'A distinct ABI entry appends to the same dynamic storage array used as '
                                   'the loop bound. Its body contains a possibly conditional effect; available gas and '
                                   'actual collection size require separate assessment.', state_declaration_id=slot,
                                   writer_entry_ast_id=writer[0]['id'])
        for path, (slot, expected, equal, guard), external, update, check in dependencies:
            for writer, write, value in writers[slot]:
                if (writer[0]['id'] != path[0]['id'] and writer[0]['scope'] == path[0]['scope'] and
                        (value is None or (value == expected) != equal)):
                    yield self.row(path, 'denial_of_service', 'cross_entry_phase_dependency', external,
                                   [('phase_writer', write), ('required_phase', guard), ('progress_write', update),
                                    ('required_external_result', check), ('writer_helper_call', writer[2])], .84 if update else .72,
                                   'A distinct ABI entry writes the phase used by the required check. '
                                   'The entry depends on this uncaught external operation. Availability and duration are '
                                   'undetermined; an immediately following persistent write is cited when present.', state_declaration_id=slot,
                                   writer_entry_ast_id=writer[0]['id'])


def general_impact_sites(index, ctx, path='contract.sol'):
    """Return source-bound, candidate-only observations for a verified compact compiler AST."""
    if ctx is None:
        return []
    if not isinstance(path, str) or not path or ctx != verified_ast_context(index):
        raise ValueError('General impact review requires matching source and compiler context')
    if ctx['root'].get('nodeType') != 'SourceUnit':
        return []
    review = _Impact(index, ctx, path)
    rows = {}
    for group in (review.availability(), *(review.numeric_effects(p) for p in review.paths)):
        for row in group:
            if not row:
                continue
            key = (row['family'], row['rule'], row['ast_id'], row['entry_ast_id'],
                   tuple((p['role'], p['ast_id']) for p in row['related']))
            rows[key] = row
    return sorted(rows.values(), key=lambda r: (-r['score'], r['start'], r['rule'], r['entry_ast_id']))
