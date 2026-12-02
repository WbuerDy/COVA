"""Optional 0.8.x integer-precision review for compiler-bound state and asset effects."""
from dataclasses import dataclass
import re

from contract_evidence.source.alignment_scopes import verified_ast_context
from contract_evidence.source.source_index import _ungroup_expression
from .general_impact_review import _Impact, _call_bindings, _params, _require
from .modern_arithmetic_review import _constant, _integer


@dataclass(frozen=True)
class _Scalar:
    """An exact affine expression in at most one unmodified numeric ABI parameter."""
    ref: int | None
    factor: int
    offset: int


def _limits(kind):
    signed, bits = kind
    return (-(1 << (bits-1)), (1 << (bits-1))-1) if signed else (0, (1 << bits)-1)


def _literal(n):
    return _Scalar(None, 0, n)


def _combine(x, y, op):
    if op == '*' and not (x.factor and y.factor):
        if y.factor:
            x, y = y, x
        return _Scalar(x.ref, x.factor*y.offset, x.offset*y.offset)
    if op in ('+', '-') and (not x.factor or not y.factor or x.ref == y.ref):
        sign = 1 if op == '+' else -1
        factor = x.factor + sign*y.factor
        ref = x.ref if x.factor else y.ref
        return _Scalar(ref if factor else None, factor, x.offset + sign*y.offset)


class _Domain:
    """Intersect exact integer inequalities without generating input values or executing code."""
    def __init__(self, review, entry, edge):
        self.review = review
        self.params = {p['id']: _limits(_integer(p)) for p in _params(entry) if _integer(p)}
        self.bindings = _call_bindings(edge, review.calls[edge['id']]) if edge else {}

    def restrict(self, x, lo=None, hi=None):
        if not x.factor:
            return (lo is None or lo <= x.offset) and (hi is None or x.offset <= hi)
        if x.factor < 0:
            return self.restrict(_Scalar(x.ref, -x.factor, -x.offset),
                                 -hi if hi is not None else None, -lo if lo is not None else None)
        left, right = self.params[x.ref]
        if lo is not None:
            left = max(left, -((x.offset-lo)//x.factor))
        if hi is not None:
            right = min(right, (hi-x.offset)//x.factor)
        self.params[x.ref] = left, right
        return left <= right

    def bounds(self, x):
        if not x.factor:
            return x.offset, x.offset
        a, b = self.params[x.ref]
        values = x.factor*a + x.offset, x.factor*b + x.offset
        return min(values), max(values)

    def scalar(self, expr, seen=frozenset()):
        n = _ungroup_expression(expr)
        ident = n.get('id')
        if ident in seen or ident not in self.review.view.nodes or len(seen) >= 32:
            return None
        seen = seen | {ident}
        num = _constant(n)
        if num is not None:
            return _literal(num)
        kind = _integer(n)
        if not kind:
            return None
        if n.get('nodeType') == 'Identifier':
            ref = self.review.view.ref(n)
            if ref in self.bindings and not self.review.numeric.mutations.get(ref):
                return self.scalar(self.bindings[ref], seen)
            if ref in self.params and not self.review.numeric.mutations.get(ref):
                return _Scalar(ref, 1, 0)
            decl = self.review.raw.get(ref, {})
            origin = decl.get('value') if decl.get('constant') else self.review.numeric.definition(ref, n, {})
            return self.scalar(origin, seen) if origin else None
        if n.get('kind') == 'typeConversion' and len(n.get('arguments', [])) == 1:
            source = n['arguments'][0]
            value = self.scalar(source, seen)
            if value is not None:
                a, b = self.bounds(value)
                lo, hi = _limits(kind)
                return value if lo <= a and b <= hi else None
        if n.get('nodeType') == 'BinaryOperation' and not n.get('function') and n.get('operator') in ('+', '-', '*'):
            a, b = self.scalar(n['leftExpression'], seen), self.scalar(n['rightExpression'], seen)
            if a is not None and b is not None:
                value = _combine(a, b, n['operator'])
                # Restrict to an interval on which each intermediate has its ordinary integer value.
                if value is not None and self.restrict(value, *_limits(kind)):
                    return value
        return None

    def check(self, expr, positive, numerator, denominator):
        expr = _ungroup_expression(expr)
        if expr.get('kind') == 'bool':
            return (expr.get('value') == 'true') == positive
        op = expr.get('operator')
        if expr.get('function'):
            return False
        if op == '!':
            return self.check(expr['subExpression'], not positive, numerator, denominator)
        if op == '&&' and positive:
            return all(self.check(expr[side], True, numerator, denominator)
                       for side in ('leftExpression', 'rightExpression'))
        if op not in ('<', '<=', '>', '>=', '==', '!='):
            return False
        a, b = self.scalar(expr['leftExpression']), self.scalar(expr['rightExpression'])
        if a is None or b is None:
            return False
        if not positive:
            op = {'<':'>=', '<=':'>', '>':'<=', '>=':'<', '==':'!=', '!=':'=='}[op]
        delta = _combine(a, b, '-')
        if delta is not None:
            if op == '!=':
                lo, hi = self.bounds(delta)
                if lo >= 0:
                    return self.restrict(delta, 1)
                if hi <= 0:
                    return self.restrict(delta, hi=-1)
                return False
            lo, hi = {'<':(None,-1), '<=':(None,0), '>':(1,None), '>=':(0,None), '==':(0,0)}[op]
            return self.restrict(delta, lo, hi)
        # The queried quotient already requires numerator < denominator. A comparison
        # of those same two independent parameters can be evaluated under this condition.
        return ((a == numerator and b == denominator and op in ('<', '<=', '!=')) or
                (a == denominator and b == numerator and op in ('>', '>=', '!=')))

    def positive_zero(self, a, b):
        if not self.restrict(a, 1):
            return False
        diff = _combine(b, a, '-')
        if diff is not None:
            return self.restrict(diff, 1)
        # Independent ABI declarations and independent unary constraints make these
        # extrema jointly attainable on the modeled interval.
        return self.bounds(a)[0] < self.bounds(b)[1]


def _checks(review, owner, points):
    """Straight-line guards and explicitly entered if arms; opaque control flow abstains."""
    if owner.get('modifiers') or not points:
        return None
    checks = []
    for node in review.view.tree(owner['body']):
        kind = node.get('nodeType')
        if node['id'] in review.dead:
            continue
        if kind in ('TryStatement','ForStatement','WhileStatement','DoWhileStatement','RevertStatement'):
            return None
        if kind == 'IfStatement':
            for branch, positive in (('trueBody',True), ('falseBody',False)):
                child = node.get(branch)
                if child and all(review.view.inside(p, child) for p in points):
                    checks.append((node['condition'], positive))
                    break
            else:
                return None
        if kind == 'FunctionCall':
            condition = _require(node)
            if condition:
                checks.append((condition,True))
            callee_type = (node.get('expression') or {}).get('typeDescriptions', {}).get('typeIdentifier') or ''
            if callee_type.startswith('t_function_revert_'):
                return None
    return checks


def _value_nodes(review, path, value, edge):
    """Follow existing scalar definitions and source-local wrappers for primitive operators."""
    todo, seen = [(value, edge)], set()
    while todo:
        expr, via = todo.pop()
        key = expr['id'], (via or {}).get('id')
        if key in seen:
            continue
        seen.add(key)
        owner = review.view.point(expr)
        if not owner:
            continue
        helper = review.calls[via['id']] if via else None
        bound = _call_bindings(via, helper) if helper and helper['id'] == owner['function_ast_id'] else {}
        for op, resolved in review.trace(expr, bound, via, not path[2] and not via):
            library = review.library_binary(op) if resolved is None else None
            if library:
                prim, left, right = library
                if prim['operator'] == '*' and 0 in (_constant(left), _constant(right)):
                    continue
                todo.extend(((left, resolved), (right, resolved)))
            yield op, resolved, library


def _quotients(review, path, sink, value):
    entry, owner, invoke = path
    if sink.get('operator') in ('/=', '%='):
        # A zero divisor would stop the persistent write itself.
        return
    contributors = list(_value_nodes(review, path, value, invoke))
    required_divisors = set()
    for op, edge, library in contributors:
        if library and library[0]['operator'] == '/':
            divisor = library[2]
        elif op.get('nodeType') == 'BinaryOperation' and op.get('operator') in ('/', '%') and not op.get('function'):
            divisor = op['rightExpression']
        else:
            continue
        required_divisors.update((n['id'], (via or {}).get('id')) for n, via, _ in _value_nodes(review, path, divisor, edge))
    for op, edge, library in contributors:
        if (op['id'], (edge or {}).get('id')) in required_divisors:
            continue
        if library and library[0]['operator'] == '/':
            original, left, right = library
        elif op.get('nodeType') == 'BinaryOperation' and op.get('operator') == '/' and not op.get('function') and _integer(op):
            original, left, right = None, op['leftExpression'], op['rightExpression']
        else:
            continue
        domain = _Domain(review, entry, edge)
        numerator, denominator = domain.scalar(left), domain.scalar(right)
        if numerator is None or denominator is None:
            continue
        points = [sink, op] + ([edge] if edge else [])
        owners = {review.view.point(n)['function_ast_id'] for n in points}
        checks = []
        for ident in owners:
            selected = [n for n in points if review.view.point(n)['function_ast_id'] == ident]
            guard = _checks(review, review.raw[ident], selected)
            if guard is None:
                break
            checks.extend(guard)
        else:
            if not all(domain.check(check, polarity, numerator, denominator) for check, polarity in checks):
                continue
            if not domain.positive_zero(numerator, denominator):
                continue
            yield review.row(path, 'arithmetic', 'impact_positive_integer_quotient_can_round_to_zero', op,
                             [('consuming_effect', sink), ('internal_value_edge', edge),
                              ('library_division', original), *[('scanned_guard', n) for n, _ in checks[:2]]], .78,
                             'The scanned integer ranges and guards permit a positive numerator smaller than '
                             'the positive denominator. The zero quotient contributes to a stored value or '
                             'asset amount. Other runtime conditions and intended rounding require review.')


def refined_arithmetic_sites(index, ctx, path='contract.sol'):
    """Emit additional precision-review candidates for a verified Solidity 0.8.x source."""
    if ctx is None:
        return []
    if not isinstance(path, str) or not path or ctx != verified_ast_context(index):
        raise ValueError('Precision review requires matching source and compiler context')
    compiler = (index['compiler_ast'].get('provenance', {}).get('compiler') or {}).get('version') or ''
    if ctx['root'].get('nodeType') != 'SourceUnit' or not re.fullmatch(r'v?0\.8\.\d+(?:[-+][\w.+-]+)?', compiler):
        return []
    review = _Impact(index, ctx, path)
    selected = {}
    for entry in review.paths:
        for sink in review.view.tree(entry[1]['body']):
            if sink['id'] in review.dead:
                continue
            if review.view.state(review.view.writable(sink)) and _integer(sink):
                value = sink.get('rightHandSide')
            else:
                value = review.asset_amount(sink)
            if value:
                for row in _quotients(review, entry, sink, value):
                    if row:
                        key = row['ast_id'], row['entry_ast_id'], tuple(p['ast_id'] for p in row['related'])
                        selected[key] = row
    return sorted(selected.values(), key=lambda r: (r['file'], r['start'], r['end'], r['entry_ast_id']))
