"""Project complete compiler failure paths using only existing packet facts."""
from __future__ import annotations

import json

from contract_evidence.compiler.compiler_failure_paths import analyze_private_failure_paths, analyze_closed_entries


class _Unavailable(Exception):
    """A compiler observation has no exact, permitted packet counterpart."""


class _Mapping:
    def __init__(self, projection, packet, path):
        self.projection, self.packet, self.path = projection, packet, path
        self.index = projection.aligned['files'][path]['index']
        self.facts = {fact['id']: fact for fact in packet['evidence']}
        self.required = set()
        self.inventories = {}

    def opaque(self, prefix, original):
        encoded = json.dumps(original, sort_keys=True)
        matches = [key for key, value in self.projection.audit_maps.get(prefix, {}).items()
                   if json.dumps(value, sort_keys=True) == encoded]
        if len(matches) != 1:
            raise _Unavailable
        return matches[0]

    def fact(self, identifier, kind, function=None):
        fact = self.facts.get(identifier, {})
        if fact.get('kind') != kind or function is not None and fact.get('function_id') != function:
            raise _Unavailable
        self.required.add(identifier)
        return fact

    def node(self, ast_id, kind=None):
        node = self.projection.ast_ranges[self.path].get(ast_id, {})
        if not node or kind is not None and node.get('kind') != kind:
            raise _Unavailable
        return node

    def function(self, ast_id):
        node = self.node(ast_id)
        declarations = [dec for dec in self.index['declarations'] if dec.get('ast_id') == ast_id
                        and (dec['start'], dec['end']) == (node['start'], node['end'])]
        if len(declarations) != 1:
            raise _Unavailable
        code = self.projection.code_for_declaration.get((self.path, declarations[0]['id']))
        identifier = self.opaque('F', code)
        self.fact(identifier, 'function')
        return code, identifier, declarations[0]['id']

    def operation(self, ast_id, function, kind=None):
        node = self.node(ast_id)
        anchors = [anchor for anchor in self.index['anchors'] if anchor.get('ast_id') == ast_id
                   and (anchor['start'], anchor['end']) == (node['start'], node['end'])
                   and (kind is None or anchor['kind'] == kind)]
        if len(anchors) != 1:
            raise _Unavailable
        key = (self.path, anchors[0]['id'])
        if key not in self.projection.operations:
            raise _Unavailable
        identifier = self.opaque('O', key)
        fact = self.fact(identifier, 'operation', function)
        if fact.get('indexing_mode') != 'ast':
            raise _Unavailable
        return identifier

    def inventory(self, code, function, declaration):
        anchors = [anchor for anchor in self.index['anchors'] if anchor['declaration_id'] == declaration]
        identifiers = []
        for anchor in anchors:
            key = (self.path, anchor['id'])
            if key not in self.projection.operations:
                raise _Unavailable
            identifier = self.opaque('O', key)
            self.fact(identifier, 'operation', function)
            identifiers.append(identifier)
        visible = {fact['id'] for fact in self.facts.values()
                   if fact.get('kind') == 'operation' and fact.get('function_id') == function}
        if (len(identifiers) != len(set(identifiers)) or visible != set(identifiers)
                or len(identifiers) != self.projection.operation_counts[code]):
            raise _Unavailable
        self.inventories[function] = len(identifiers)
        return identifiers

    def guard(self, ast_id, kind, code, function):
        ast_kind = {'if': 'IfStatement', 'return': 'Return',
                    'modifier_application': 'ModifierInvocation'}[kind]
        node = self.node(ast_id, ast_kind)
        guards = [guard for guard in self.projection.selected['guards'] if guard['code_id'] == code
                  and guard['kind'] == kind and len(guard['source_refs']) == 1
                  and guard['source_refs'][0]['file'] == self.path
                  and guard['source_refs'][0]['start'] == node['start']]
        if len(guards) != 1:
            raise _Unavailable
        ref = guards[0]['source_refs'][0]
        if kind == 'if':
            if not node['start'] < ref['end'] <= node['end']:
                raise _Unavailable
        else:
            source = self.index['source']
            if source[min(ref['end'], node['end']):max(ref['end'], node['end'])].strip(' ;\t\n\r'):
                raise _Unavailable
        identifier = self.opaque('G', guards[0]['id'])
        fact = self.fact(identifier, 'control_transfer' if kind == 'return' else 'guard', function)
        if kind == 'return':
            if fact.get('effect') != 'function_return':
                raise _Unavailable
        elif fact.get('guard_kind') != kind:
            raise _Unavailable
        return identifier

    def relation(self, ast_id, code, function, helper_code, helper_function):
        node = self.node(ast_id, 'FunctionCall')
        relations = [relation for relation in self.projection.selected['state_relations']
                     if relation['kind'] == 'call_dependency' and relation['source_code_id'] == code
                     and relation['target_code_ids'] == [helper_code] and len(relation['source_refs']) == 1
                     and relation['source_refs'][0]['file'] == self.path
                     and (relation['source_refs'][0]['start'], relation['source_refs'][0]['end']) ==
                         (node['start'], node['end'])]
        if len(relations) != 1:
            raise _Unavailable
        identifier = self.opaque('D', relations[0]['id'])
        fact = self.fact(identifier, 'call_relation', function)
        alternatives = fact.get('alternatives', [])
        if (fact.get('binding_basis') != 'compiler_ast' or fact.get('resolution') != 'resolved'
                or fact.get('target_function_ids') != [helper_function] or len(alternatives) != 1
                or alternatives[0].get('target_function_id') != helper_function
                or alternatives[0].get('binding_status') != 'bound_syntax'):
            raise _Unavailable
        return identifier

    def trace(self, raw):
        helper_code, helper, helper_decl = self.function(raw['helper_ast_id'])
        operation = self.operation(raw['operation_ast_id'], helper, 'external_call')
        symbol = self.opaque('V', self.projection.ast_key(self.path, raw['result_ast_id']))
        result = dict(backend='compiler_ast', scope='private_return_failure',
            helper_shape=raw['helper_shape'], result_symbol_id=symbol,
            return_id=self.guard(raw['return_ast_id'], 'return', helper_code, helper),
            helper_guard_id=self.guard(raw['helper_guard_ast_id'], 'if', helper_code, helper),
            helper_operation_ids=self.inventory(helper_code, helper, helper_decl),
            event_operation_ids=[self.operation(ast_id, helper, 'call') for ast_id in raw['event_ast_ids']],
            caller_reference_count=raw['caller_reference_count'], callers=[])
        if self.facts[operation].get('result_binding', {}).get('symbol_ids') != [symbol]:
            raise _Unavailable
        for caller in raw['callers']:
            code, function, declaration = self.function(caller['function_ast_id'])
            entry = dict(function_id=function,
                operation_id=self.operation(caller['call_ast_id'], function, 'call'),
                call_relation_id=self.relation(caller['call_ast_id'], code, function, helper_code, helper),
                guard_id=self.guard(caller['guard_ast_id'], 'if', code, function),
                caller_shape=caller['caller_shape'], operation_ids=self.inventory(code, function, declaration),
                success_effect_ids=[self.operation(ast_id, function) for ast_id in caller['success_effect_ast_ids']],
                modifiers=[])
            for modifier in caller['modifiers']:
                modifier_code, modifier_function, modifier_decl = self.function(modifier['definition_ast_id'])
                entry['modifiers'].append(dict(
                    guard_id=self.guard(modifier['invocation_ast_id'], 'modifier_application', code, function),
                    function_id=modifier_function, modifier_shape=modifier['modifier_shape'],
                    operation_ids=self.inventory(modifier_code, modifier_function, modifier_decl)))
            result['callers'].append(entry)
        if len(result['callers']) != result['caller_reference_count']:
            raise _Unavailable
        # One candidate must already own the entire closure. A sibling candidate's
        # visible facts never extend that candidate's permissions or inventory.
        for candidate in self.packet['candidates']:
            own = set(candidate.get('evidence_ids', []))
            if candidate.get('category') != 'SWC-104' or not self.required <= own:
                continue
            reports = [self.facts[key] for key in own if key in self.facts
                       and self.facts[key].get('kind') == 'report']
            if not any(operation in report.get('operation_ids', []) for report in reports):
                continue
            if all([row['indexed_operation_count'] for row in candidate.get('operation_inventory', [])
                    if row['function_id'] == function] == [count]
                   for function, count in self.inventories.items()):
                return operation, result
        raise _Unavailable


def attach_failure_paths(projection, packet):
    """Attach fully mapped observations without allocating IDs or widening scope."""
    for path, file in projection.aligned['files'].items():
        for ast_id in analyze_closed_entries(file['source'], file['index']):
            mapping = _Mapping(projection, packet, path)
            try:
                _, function, _ = mapping.function(ast_id)
            except _Unavailable:
                continue
            mapping.facts[function]['entry_reference_scope'] = 'no_local_references'
        for raw in analyze_private_failure_paths(file['source'], file['index']):
            mapping = _Mapping(projection, packet, path)
            try:
                operation, trace = mapping.trace(raw)
            except _Unavailable:
                continue
            mapping.facts[operation]['failure_path'] = trace
            for identifier in trace['event_operation_ids']:
                mapping.facts[identifier]['event_binding'] = 'compiler_event'
