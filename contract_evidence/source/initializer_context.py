"""Compiler-reference initializer context for unchanged selected operations.

This is a source dependency overlay, not a runtime reaching-value proof. Even a
mutable state's direct read always leaves its initialization epoch unproven.
Nothing here changes the existing data-flow graph, candidate pool, or votes.
"""
import hashlib
import json
import re

from .source_index import _attrs, _mask, _node_kind
from .semantic_dependencies import _children
from .structural_context import (source_catalog, selected_origins, context_item,
                                 merge_context_items)


_EXPRESSION_KINDS = {'Assignment', 'BinaryOperation', 'UnaryOperation', 'FunctionCall',
    'FunctionCallOptions', 'MemberAccess', 'IndexAccess', 'IndexRangeAccess', 'Conditional',
    'TupleExpression', 'NewExpression', 'Identifier', 'Literal', 'ElementaryTypeNameExpression'}
_LOOPS = {'ForStatement', 'WhileStatement', 'DoWhileStatement'}
_BRANCHES = _LOOPS | {'IfStatement', 'TryStatement', 'Conditional'}


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False)


def _field(raw, key, fallback_index=None):
    if 'nodeType' in raw:
        return raw.get(key)
    children = _children(raw)
    if fallback_index is not None and len(children) > fallback_index:
        return children[fallback_index]
    return None


def _initializer(raw):
    """The AST expression child is separate from its declaration/type children."""
    if 'nodeType' in raw:
        return raw.get('value' if _node_kind(raw) == 'VariableDeclaration' else 'initialValue')
    expressions = [c for c in _children(raw) if _node_kind(c) in _EXPRESSION_KINDS]
    return expressions[0] if len(expressions) == 1 else None


def _type(raw):
    attrs = _attrs(raw)
    descriptions = attrs.get('typeDescriptions') or {}
    return descriptions.get('typeIdentifier', ''), descriptions.get('typeString', attrs.get('type', ''))


def _scalar_declaration(raw):
    """Only value types have the supported scalar def/use and write semantics."""
    ident, text = _type(raw)
    if ident:
        return (ident.startswith(('t_uint', 't_int', 't_bool', 't_address',
                                  't_enum', 't_contract', 't_function', 't_userDefinedValueType'))
                or bool(re.fullmatch(r't_bytes(?:[1-9]|[12][0-9]|3[0-2])', ident)))
    return bool(isinstance(text, str) and (
        re.fullmatch(r'(?:u?int(?:[0-9]{1,3})?|bool|address(?: payable)?|bytes(?:[1-9]|[12][0-9]|3[0-2]))', text)
        or text.startswith(('enum ', 'contract ', 'function ('))))


class _Dependencies:
    def __init__(self, catalog, origin):
        self.catalog = catalog
        self.origin = origin
        self.file = catalog['files'][origin['file']]
        self.compilation_id = self.file['compilation_id']
        self.nodes = self.file['context']['nodes']
        self.raw = self.file['context']['raw']
        self.owner_id = origin['function_ast_id']
        self.association = dict(entry_id=origin['entry_id'], anchor_id=origin['anchor_id'])
        self.items = []
        self.unavailable = []
        self.writes = []
        self.unknown_writes = []
        self.modifier_writes = {}
        self._collect_writes()
        self._collect_modifier_writes()

    def resolve(self, ident):
        if type(ident) is not int:
            return None
        return self.catalog['refs'].get((self.compilation_id, ident))

    def ancestors(self, ident):
        seen = set()
        while ident in self.nodes and ident not in seen:
            seen.add(ident)
            yield self.nodes[ident]
            ident = self.nodes[ident].get('parent_id')

    def inside(self, child_id, ancestor_id):
        return any(n['id'] == ancestor_id for n in self.ancestors(child_id))

    def diagnostic(self, reason, raw=None, **details):
        self.unavailable.append(dict(reason=reason, file=self.origin['file'],
            origin_ast_id=self.origin['ast_id'], associations=[self.association],
            reference_ast_id=(raw or {}).get('id'), **details))

    def event_call(self, raw):
        if _node_kind(raw) != 'FunctionCall':
            return False
        callee = _field(raw, 'expression', 0) or {}
        target = self.resolve(_attrs(callee).get('referencedDeclaration'))
        return bool(target and target[1]['kind'] == 'EventDefinition')

    def event_ancestor(self, ident):
        return any(n['kind'] == 'EmitStatement' or self.event_call(self.raw[n['id']])
                   for n in self.ancestors(ident))

    def lvalue_base_ids(self, raw):
        if not isinstance(raw, dict):
            return set()
        kind = _node_kind(raw)
        if kind == 'Identifier':
            return {raw['id']}
        if kind in {'IndexAccess', 'IndexRangeAccess'}:
            return self.lvalue_base_ids(_field(raw, 'baseExpression', 0))
        if kind == 'MemberAccess':
            return {raw['id']} | self.lvalue_base_ids(_field(raw, 'expression', 0))
        if kind == 'TupleExpression':
            return set().union(*(self.lvalue_base_ids(c) for c in _children(raw)))
        return set()

    def value_read(self, raw):
        # A selected IndexAccess/MemberAccess may itself be an assignment LHS.
        # Preserve reads of its index while excluding the written storage base.
        for node in self.ancestors(raw['id']):
            parent = self.raw[node['id']]
            if node['kind'] == 'Assignment' and _attrs(parent).get('operator') == '=':
                if raw['id'] in self.lvalue_base_ids(_field(parent, 'leftHandSide', 0)):
                    return False
            if node['kind'] == 'UnaryOperation' and _attrs(parent).get('operator') == 'delete':
                if raw['id'] in self.lvalue_base_ids(_field(parent, 'subExpression', 0)):
                    return False
        return True

    def state_member_read(self, raw, declaration):
        ident, text = _type(raw)
        function = ident.startswith('t_function') or str(text).startswith('function (')
        if not ident and not text:
            self.diagnostic('state_member_type_unavailable', raw)
            return False
        if not function:
            return True
        # A public state's member binds the getter FUNCTION, including metadata
        # uses such as its selector. Only an actual call through that member can
        # read the resolved state declaration. This uses compiler type and AST
        # callee position, never variable or contract spelling.
        if _attrs(declaration).get('visibility') != 'public':
            return False
        resolved = self.resolve(raw['id'])
        if resolved is None:
            return False
        path, node, _ = resolved
        context = self.catalog['files'][path]['context']
        parent = context['raw'].get(node.get('parent_id'), {})
        return (_node_kind(parent) == 'FunctionCall'
                and (_field(parent, 'expression', 0) or {}).get('id') == raw['id']
                and _attrs(parent).get('kind', 'functionCall') == 'functionCall'
                and not _attrs(parent).get('type_conversion'))

    def reads(self, raw, *, lhs=False):
        """Enumerate value reads; writing an identifier is not reading its value."""
        if not isinstance(raw, dict):
            return
        kind = _node_kind(raw)
        if kind in {'EmitStatement', 'InlineAssembly'} or self.event_call(raw):
            return
        if kind == 'Identifier':
            if not lhs and self.value_read(raw):
                yield raw
            return
        if kind == 'VariableDeclaration':
            yield from self.reads(_initializer(raw))
            return
        if kind == 'VariableDeclarationStatement':
            yield from self.reads(_initializer(raw))
            return
        if kind == 'Assignment':
            left = _field(raw, 'leftHandSide', 0)
            right = _field(raw, 'rightHandSide', 1)
            yield from self.reads(left, lhs=_attrs(raw).get('operator') == '=')
            yield from self.reads(right)
            return
        if kind == 'UnaryOperation' and _attrs(raw).get('operator') == 'delete':
            yield from self.reads(_field(raw, 'subExpression', 0), lhs=True)
            return
        if kind in {'IndexAccess', 'IndexRangeAccess'} and lhs:
            base = _field(raw, 'baseExpression', 0)
            for child in _children(raw):
                yield from self.reads(child, lhs=child.get('id') == (base or {}).get('id'))
            return
        if kind == 'MemberAccess':
            if not lhs:
                target = self.resolve(_attrs(raw).get('referencedDeclaration'))
                if (target and target[1]['kind'] == 'VariableDeclaration'
                        and _attrs(target[2]).get('stateVariable') is True and self.value_read(raw)
                        and self.state_member_read(raw, target[2])):
                    yield raw
            yield from self.reads(_field(raw, 'expression', 0), lhs=lhs)
            return
        # Other declaration and body nodes cannot make an operation depend on
        # all children of a function/block merely because they share a scope.
        if kind in {'FunctionDefinition', 'ModifierDefinition', 'Block', 'UncheckedBlock'}:
            return
        for child in _children(raw):
            yield from self.reads(child, lhs=lhs)

    def lhs_targets(self, raw):
        """Return IDs written through a scalar/root, independently of read refs."""
        if not isinstance(raw, dict):
            return []
        kind = _node_kind(raw)
        if kind == 'Identifier':
            ident = _attrs(raw).get('referencedDeclaration')
            return [ident] if type(ident) is int and ident >= 0 else []
        if kind in {'IndexAccess', 'IndexRangeAccess'}:
            return self.lhs_targets(_field(raw, 'baseExpression', 0))
        if kind == 'MemberAccess':
            ident = _attrs(raw).get('referencedDeclaration')
            target = self.resolve(ident)
            if target and _attrs(target[2]).get('stateVariable') is True:
                return [ident]
            return self.lhs_targets(_field(raw, 'expression', 0))
        if kind == 'TupleExpression':
            return [ident for child in _children(raw) for ident in self.lhs_targets(child)]
        return []

    def _collect_writes(self):
        for ident, node in self.nodes.items():
            if not self.inside(ident, self.owner_id):
                continue
            raw, kind = self.raw[ident], node['kind']
            targets, expression, scalar = [], None, False
            if kind == 'VariableDeclarationStatement':
                declarations = [c for c in _children(raw) if _node_kind(c) == 'VariableDeclaration']
                targets = [d['id'] for d in declarations]
                expression = _initializer(raw)
                scalar = len(targets) == 1
            elif kind == 'Assignment':
                lhs = _field(raw, 'leftHandSide', 0)
                targets = self.lhs_targets(lhs)
                expression = _field(raw, 'rightHandSide', 1)
                scalar = _node_kind(lhs or {}) == 'Identifier'
            elif kind == 'UnaryOperation' and _attrs(raw).get('operator') in {'++', '--', 'delete'}:
                lhs = _field(raw, 'subExpression', 0)
                targets = self.lhs_targets(lhs)
                if _attrs(raw).get('operator') in {'++', '--'}:
                    expression = lhs
                    scalar = _node_kind(lhs or {}) == 'Identifier'
            elif kind == 'InlineAssembly' or (kind == 'FunctionCall' and not self.event_call(raw)):
                # The caller cannot generally prove the transitive state effects
                # of a call or assembly. Preserve its ID as an epoch limitation.
                self.unknown_writes.append(dict(kind='unknown_assembly_write_epoch' if kind == 'InlineAssembly'
                                               else 'unknown_call_write_epoch',
                                               file=self.origin['file'], ast_id=ident))
            for target in targets:
                self.writes.append(dict(target=target, node=node, raw=raw, expression=expression,
                                        scalar=scalar))

    def _collect_modifier_writes(self):
        for ident, node in self.nodes.items():
            if node['kind'] != 'ModifierInvocation' or not self.inside(ident, self.owner_id):
                continue
            invocation = self.raw[ident]
            callee = _field(invocation, 'modifierName', 0) or {}
            resolved = self.resolve(_attrs(callee).get('referencedDeclaration'))
            self.unknown_writes.append(dict(kind='unknown_modifier_write_epoch',
                                           file=self.origin['file'], ast_id=ident))
            if not resolved or resolved[1]['kind'] != 'ModifierDefinition':
                continue
            path, declaration, _ = resolved
            context = self.catalog['files'][path]['context']
            descendants = []
            for child_id, child in context['nodes'].items():
                current, seen = child, set()
                while current and current['id'] not in seen:
                    seen.add(current['id'])
                    if current['id'] == declaration['id']:
                        descendants.append(child)
                        break
                    current = context['nodes'].get(current.get('parent_id'))
            placeholders = [n for n in descendants if n['kind'] == 'PlaceholderStatement']
            if not placeholders:
                continue
            first_placeholder = min(n['start'] for n in placeholders)
            for child in descendants:
                raw = context['raw'][child['id']]
                if child['end'] > first_placeholder:
                    continue
                lhs = None
                if child['kind'] == 'Assignment':
                    lhs = _field(raw, 'leftHandSide', 0)
                elif child['kind'] == 'UnaryOperation' and _attrs(raw).get('operator') in {'++', '--', 'delete'}:
                    lhs = _field(raw, 'subExpression', 0)
                for target in self.lhs_targets(lhs):
                    self.modifier_writes.setdefault(target, []).append(dict(
                        file=path, ast_id=child['id'], modifier_ast_id=declaration['id'],
                        invocation_ast_id=ident))

    def prior_writes(self, target, read):
        normal = self.nodes.get(read.get('id'))
        if normal is None:
            return []
        loops = [n['id'] for n in self.ancestors(read['id']) if n['kind'] in _LOOPS]
        values = []
        for write in self.writes:
            if write['target'] != target or self.inside(read['id'], write['node']['id']):
                continue
            if (write['node']['end'] <= normal['start'] or
                    any(self.inside(write['node']['id'], loop) for loop in loops)):
                values.append(write)
        return sorted(values, key=lambda w: (w['node']['end'], w['node']['start']), reverse=True)

    def definite(self, write, read):
        """A supported definition precedes the read in a common block sequence."""
        read_ancestors = {n['id'] for n in self.ancestors(read['id'])}
        for node in self.ancestors(write['node']['id']):
            if node['id'] in read_ancestors and node['kind'] in {'Block', 'UncheckedBlock'}:
                return write['node']['end'] <= self.nodes[read['id']]['start']
            if node['kind'] in _BRANCHES:
                return False
        return False

    def barriers(self, read):
        normal = self.nodes.get(read.get('id'))
        if normal is None:
            return []
        return [barrier for barrier in self.unknown_writes
                if self.nodes[barrier['ast_id']]['end'] <= normal['start']
                and not self.inside(read['id'], barrier['ast_id'])]

    def declaration_projection(self, path, normal, raw):
        file = self.catalog['files'][path]
        source, initializer = file['source'], _initializer(raw)
        resolved = self.resolve((initializer or {}).get('id'))
        if (not initializer or not resolved or resolved[0] != path
                or not normal['start'] <= resolved[1]['start'] < resolved[1]['end'] <= normal['end']):
            return None
        masked = _mask(source, keep_string_bounds=True)
        # Verify actual declaration assignment punctuation independently of the
        # AST child's presence; no implicit-zero or missing initializer guesses.
        before = masked[normal['start']:resolved[1]['start']].rstrip()
        if not before.endswith('=') or before.endswith(('==', '!=', '>=', '<=')):
            return None
        if masked[resolved[1]['end']:normal['end']].strip():
            return None
        end = normal['end']
        semicolon = source[end:end+1] == ';'
        if semicolon:
            end += 1
        return dict(start=normal['start'], end=end,
                    quote_sha256=hashlib.sha256(source[normal['start']:end].encode()).hexdigest()), initializer, semicolon

    def follow(self, read, *, reference_ids=(), local_ids=(), initializer_ids=(), seen=frozenset(),
               runtime=True, inherited_barriers=()):
        attrs = _attrs(read)
        ident = attrs.get('referencedDeclaration')
        if type(ident) is not int:
            self.diagnostic('missing_compiler_reference', read)
            return
        if ident < 0:
            return  # Compiler builtins are not user state declarations.
        target = self.resolve(ident)
        if target is None:
            self.diagnostic('unresolved_compilation_reference', read, referenced_declaration=ident)
            return
        path, normal, raw = target
        if normal['kind'] != 'VariableDeclaration':
            return
        key = (ident, read.get('id'), runtime)
        if key in seen:
            self.diagnostic('cyclic_reference_dependency', read)
            return
        seen = seen | {key}
        reference_ids = reference_ids + (read['id'],)
        state = _attrs(raw).get('stateVariable') is True
        if state and not _scalar_declaration(raw):
            self.diagnostic('reference_type_initializer_dependency_unsupported', read,
                            declaration_ast_id=ident)
            return
        writes = self.prior_writes(ident, read) if runtime and path == self.origin['file'] else []
        # Inherited state declarations live in a different source file, but
        # writes to their compiler ID still belong to this selected function.
        if runtime and state and path != self.origin['file']:
            writes = self.prior_writes(ident, read)
        if state:
            if runtime and ident in self.modifier_writes:
                self.diagnostic('state_modifier_write_before_read', read,
                                modifier_write_barriers=self.modifier_writes[ident])
                return
            if writes:
                self.diagnostic('state_write_before_read', read,
                                write_ast_ids=sorted(w['node']['id'] for w in writes))
                return
            projected = self.declaration_projection(path, normal, raw)
            if projected is None:
                self.diagnostic('state_initializer_unavailable', read, declaration_ast_id=ident)
                return
            projection, initializer, semicolon = projected
            barriers = list(inherited_barriers) + (self.barriers(read) if runtime else [])
            barriers = list({_canonical(b): b for b in barriers}.values())
            proof = dict(kind='compiler_reference_initializer_dependency', associations=[self.association],
                origin_ast_id=self.origin['ast_id'], declaration_ast_id=ident,
                reference_ast_ids=list(reference_ids), local_definition_ast_ids=list(local_ids),
                initializer_declaration_ast_ids=list(initializer_ids),
                initialization_epoch=('constant_declaration' if _attrs(raw).get('constant') is True
                                      else 'initialization_epoch_unproven'),
                runtime_initial_value_proven=False, write_barriers=sorted(barriers, key=_canonical),
                projection_derivation=dict(kind='state_declaration_with_initializer',
                    declaration_ast_id=ident, initializer_ast_id=initializer['id'],
                    appended_verified_semicolon=semicolon))
            self.items.append(context_item(role='global_initializer', file=path,
                snapshot_id=self.catalog['files'][path]['snapshot_id'],
                ast_binding=dict(ast_node_id=ident, kind=normal['kind'], start=normal['start'],
                                 end=normal['end'], compilation_id=self.compilation_id),
                projection=projection, scope=dict(kind='VariableDeclaration', ast_id=ident),
                associations=[self.association], proofs=[proof]))
            for ancestor_read in self.reads(initializer):
                self.follow(ancestor_read, reference_ids=reference_ids, local_ids=local_ids,
                    initializer_ids=initializer_ids + (ident,), seen=seen, runtime=False,
                    inherited_barriers=barriers)
            return
        if not runtime or path != self.origin['file']:
            return
        if not _scalar_declaration(raw):
            self.diagnostic('reference_type_local_definition_unsupported', read,
                            declaration_ast_id=ident)
            return
        if not writes:
            # Function parameters and uninitialized locals have no established
            # source initializer feeding the selected operation.
            return
        definition = writes[0]
        if not definition['scalar'] or not self.definite(definition, read):
            self.diagnostic('local_definition_after_possible_write_unavailable', read,
                            write_ast_ids=sorted(w['node']['id'] for w in writes))
            return
        assembly = [b for b in self.barriers(read)
                    if b['kind'] == 'unknown_assembly_write_epoch'
                    and self.nodes[b['ast_id']]['start'] >= definition['node']['end']]
        if assembly:
            self.diagnostic('assembly_between_local_definition_and_read', read,
                            write_barriers=assembly)
            return
        expression = definition['expression']
        if expression is None:
            self.diagnostic('local_definition_initializer_unavailable', read)
            return
        dependencies = list(self.reads(expression))
        if not dependencies:
            self.diagnostic('local_definition_has_no_reference_reads', read,
                            definition_ast_id=definition['node']['id'])
        for dependency in dependencies:
            self.follow(dependency, reference_ids=reference_ids,
                local_ids=local_ids + (definition['node']['id'],), initializer_ids=initializer_ids,
                seen=seen, inherited_barriers=inherited_barriers)
        # Compound scalar assignment reads its previous definition as well as
        # its explicit RHS. Resolve the actual LHS compiler-reference occurrence.
        if (_node_kind(definition['raw']) == 'Assignment' and
                _attrs(definition['raw']).get('operator') != '='):
            lhs = _field(definition['raw'], 'leftHandSide', 0)
            for dependency in self.reads(lhs):
                self.follow(dependency, reference_ids=reference_ids,
                    local_ids=local_ids + (definition['node']['id'],), initializer_ids=initializer_ids,
                    seen=seen, inherited_barriers=inherited_barriers)

    def build(self):
        raw = self.raw[self.origin['ast_id']]
        if self.event_ancestor(raw['id']):
            return dict(items=[], unavailable=[])
        for read in self.reads(raw):
            self.follow(read)
        return dict(items=self.items, unavailable=self.unavailable)


def build_initializer_contexts(record, native, pool, atomic):
    """Attach exact declaration context only to verified existing read origins.

    Source/AST/pool authority failures raise ValueError. Unsupported dependency
    paths remain explicit diagnostics, without adding hypotheses or votes.
    """
    catalog = source_catalog(record, native)
    origins = selected_origins(record, native, pool, atomic, catalog)
    items, unavailable = [], []
    for origin in origins:
        file = catalog['files'][origin['file']]
        owner = file['context']['nodes'].get(origin['function_ast_id'])
        if owner is None or owner['kind'] != 'FunctionDefinition':
            unavailable.append(dict(reason='unsupported_initializer_origin_scope', file=origin['file'],
                origin_ast_id=origin['ast_id'], associations=[dict(entry_id=origin['entry_id'],
                                                               anchor_id=origin['anchor_id'])]))
            continue
        result = _Dependencies(catalog, origin).build()
        items.extend(result['items'])
        unavailable.extend(result['unavailable'])
    diagnostics = {_canonical(item):item for item in unavailable}
    return dict(items=merge_context_items(items),
                unavailable=[diagnostics[key] for key in sorted(diagnostics)])
