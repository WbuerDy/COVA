"""Opt-in numeric review observations on a verified primary Solidity compact AST."""
import re
from collections import defaultdict

from contract_evidence.source.alignment_scopes import function_owner_id, verified_ast_context
from contract_evidence.source.source_index import _ungroup_expression
from .review_evidence import _ReviewRelations


def _integer(node):
    identifier = (node or {}).get('typeDescriptions', {}).get('typeIdentifier') or ''
    match = re.fullmatch(r't_(u?int)([0-9]+)', identifier)
    if match:
        width = int(match[2])
        if 8 <= width <= 256 and width % 8 == 0:
            return match[1] == 'int', width


def _constant(node):
    typ = _ungroup_expression(node).get('typeDescriptions', {}).get('typeIdentifier') or ''
    match = re.fullmatch(r't_rational_(minus_)?([0-9]{1,79})_by_1', typ)
    if match:
        return (-1 if match[1] else 1) * int(match[2])


def _already_fits(operand, target):
    """A prior explicit widening or fixed constant can prove the outer width is sufficient."""
    signed, width = target
    lower, upper = (-(1 << (width-1)), 1 << (width-1)) if signed else (0, 1 << width)
    node = _ungroup_expression(operand)
    while node.get('kind') == 'typeConversion' and len(node.get('arguments', [])) == 1:
        outer = _integer(node)
        inner = _ungroup_expression(node['arguments'][0])
        constant = _constant(inner)
        if constant is not None:
            return lower <= constant < upper
        original = _integer(inner)
        if not outer or not original or outer[0] != original[0] or original[1] > outer[1]:
            return False
        if original[0] == signed and original[1] <= width:
            return True
        node = inner
    return False


def _mutable_targets(node):
    if not node:
        return
    if node.get('nodeType') == 'Identifier':
        yield node.get('referencedDeclaration')
    elif node.get('nodeType') == 'TupleExpression':
        for part in node.get('components', []):
            yield from _mutable_targets(part)


class _ArithmeticReview:
    def __init__(self, index, ctx, path):
        self.view = _ReviewRelations(index, ctx, path, {})
        self.raw, self.nodes = ctx['raw'], ctx['nodes']
        self.origins = {}
        self.mutations = defaultdict(list)
        self.assembly_owners = set()
        for ident, node in self.raw.items():
            if ident not in self.nodes:
                continue
            kind = node.get('nodeType')
            if kind == 'InlineAssembly':
                self.assembly_owners.add(function_owner_id(self.nodes[ident], self.nodes))
            elif kind == 'Assignment':
                for ref in _mutable_targets(node.get('leftHandSide')):
                    self.mutations[ref].append(node)
            elif kind == 'UnaryOperation' and node.get('operator') in ('++', '--', 'delete'):
                for ref in _mutable_targets(node.get('subExpression')):
                    self.mutations[ref].append(node)
            elif kind == 'VariableDeclarationStatement':
                decls = node.get('declarations', [])
                value = node.get('initialValue')
                if len(decls) == 1 and decls[0] and value and _integer(decls[0]):
                    self.origins[decls[0]['id']] = (node, value)

    def parent(self, node):
        return self.raw.get(self.nodes.get(node.get('id'), {}).get('parent_id'), {})

    def precedes(self, statement, use):
        """The definition must be an earlier direct statement in a block enclosing the use."""
        block = self.parent(statement)
        if block.get('nodeType') not in ('Block', 'UncheckedBlock'):
            return False
        child = use
        while child and self.nodes.get(child['id'], {}).get('parent_id') != block['id']:
            child = self.parent(child)
        return bool(child and self.nodes[statement['id']]['end'] <= self.nodes[child['id']]['start'])

    def definition(self, ref, use, product):
        decl = self.raw.get(ref, {})
        if decl.get('nodeType') != 'VariableDeclaration' or decl.get('stateVariable') or not _integer(decl):
            return
        earlier = []
        for mutation in self.mutations.get(ref, ()):
            # Compound multiplication reads its old LHS before writing the result.
            if mutation is product and product.get('operator') == '*=':
                continue
            earlier.append(mutation)
        if not earlier:
            definition = self.origins.get(ref)
        elif len(earlier) == 1:
            assignment = earlier[0]
            statement = self.parent(assignment)
            if (assignment.get('operator') != '=' or statement.get('nodeType') != 'ExpressionStatement'
                    or statement.get('expression') != assignment
                    or assignment.get('leftHandSide', {}).get('nodeType') != 'Identifier'):
                return
            definition = (statement, assignment['rightHandSide'])
        else:
            return
        if definition and self.precedes(definition[0], use):
            return definition[1]

    def division(self, operand, owner, product):
        seen = set()
        node = _ungroup_expression(operand)
        while node.get('nodeType') == 'Identifier' and owner not in self.assembly_owners:
            ref = node.get('referencedDeclaration')
            if ref in seen:
                return
            value = self.definition(ref, node, product)
            if not value:
                return
            seen.add(ref)
            node = _ungroup_expression(value)
        if (node.get('id') in self.nodes and node.get('nodeType') == 'BinaryOperation' and node.get('operator') == '/'
                and not node.get('function') and _integer(node)
                and _constant(node['rightExpression']) not in (-1, 0, 1)
                and _constant(node['leftExpression']) != 0):
            return node

    def row(self, node, rule, strength, reason, related=(), **fields):
        point = self.view.point(node)
        links = []
        for role, other in related:
            linked = self.view.point(other)
            if linked and linked['function_ast_id'] == point['function_ast_id']:
                links.append(dict(linked, role=role))
        return dict(point, category='arithmetic', family='arithmetic', rule=rule, score=strength,
                    strength=strength, evidence_role='review_hypothesis', stage_source='structure',
                    static_vote=False, rationale=reason, mechanism=reason, related=links, related_evidence=links,
                    **fields)

    def unchecked(self, node):
        kind, op = node.get('nodeType'), node.get('operator')
        numeric = _integer(node)
        if not numeric or node.get('function'):
            return
        wraps = ((kind == 'BinaryOperation' and op in ('+', '-', '*', '**'))
                 or (kind == 'UnaryOperation' and op in ('-', '++', '--'))
                 or (kind == 'Assignment' and op in ('+=', '-=', '*=')))
        if numeric[0] and op in ('/', '/='):
            divisor = node.get('rightExpression') or node.get('rightHandSide')
            wraps = bool(divisor) and _constant(divisor) in (None, -1)
        if not wraps:
            return
        ancestor = self.parent(node)
        while ancestor and ancestor.get('nodeType') not in ('FunctionDefinition', 'ModifierDefinition'):
            if ancestor.get('nodeType') == 'UncheckedBlock':
                yield self.row(node, 'unchecked_integer_arithmetic', .75,
                               'A typed integer operation occurs lexically inside an explicit unchecked block. '
                               'Operand ranges and whether the result wraps require review.',
                               unchecked_block_ast_id=ancestor['id'])
                return
            ancestor = self.parent(ancestor)

    def multiply(self, node, owner):
        if node.get('operator') not in ('*', '*=') or node.get('function') or not _integer(node):
            return
        if node['nodeType'] == 'BinaryOperation':
            left, right = node['leftExpression'], node['rightExpression']
            operands = ((left, right), (right, left))
        elif node['nodeType'] == 'Assignment':
            left, right = node['leftHandSide'], node['rightHandSide']
            operands = ((left, right), (right, left))
        else:
            return
        links = {}
        for operand, factor in operands:
            if _constant(factor) not in (0, 1):
                division = self.division(operand, owner, node)
                if division:
                    links[division['id']] = ('integer_division', division)
        if links:
            yield self.row(node, 'integer_division_before_multiplication', .86,
                           'An integer quotient reaches a multiplication operand directly or through '
                           'dominating scalar local definitions. Any discarded remainder depends on the inputs.',
                           links.values())

    def cast(self, node):
        if (node.get('nodeType') != 'FunctionCall' or node.get('kind') != 'typeConversion'
                or node.get('expression', {}).get('nodeType') != 'ElementaryTypeNameExpression'
                or len(node.get('arguments', [])) != 1):
            return
        source, target = _integer(node['arguments'][0]), _integer(node)
        if (not source or not target or source[0] != target[0] or source[1] <= target[1]
                or _already_fits(node['arguments'][0], target)):
            return
        child, parent = node, self.parent(node)
        while parent.get('nodeType') == 'TupleExpression' and _ungroup_expression(parent) == node:
            child, parent = parent, self.parent(parent)
        consumed = (parent.get('nodeType') == 'Assignment' and parent.get('rightHandSide') == child
                    or parent.get('nodeType') in ('BinaryOperation', 'UnaryOperation') and not parent.get('function')
                    or parent.get('kind') == 'functionCall' and child in parent.get('arguments', ()))
        # The existing strict-coordinate predicate excludes a type conversion. Publish that
        # exact point as context; an actual consuming expression can independently be strict.
        primary = parent if consumed else node
        links = [('narrowing_conversion', node)] if consumed else []
        yield self.row(primary, 'narrowing_integer_cast', .80,
                       'The explicit integer conversion reduces the compiler-resolved width. '
                       'Whether a runtime value loses information depends on its range.',
                       links, signed=target[0], source_width=source[1], target_width=target[1],
                       conversion_ast_id=node['id'])

    def rows(self):
        for ident, span in self.nodes.items():
            owner = function_owner_id(span, self.nodes)
            if owner is None:
                continue
            node = self.raw[ident]
            yield from self.unchecked(node)
            yield from self.multiply(node, owner)
            yield from self.cast(node)


def arithmetic_review_chains(index, ctx, path):
    """Return human-review evidence on this exact snapshot; legacy noncompact ASTs abstain."""
    if not isinstance(path, str) or not path or ctx != verified_ast_context(index):
        raise ValueError('Arithmetic review requires a matching source and compiler context')
    if ctx['root'].get('nodeType') != 'SourceUnit':
        return []
    view = _ArithmeticReview(index, ctx, path)
    return sorted(view.rows(), key=lambda row: (-row['strength'], row['start'], row['end'],
                                                row['rule'], row.get('conversion_ast_id', -1)))
