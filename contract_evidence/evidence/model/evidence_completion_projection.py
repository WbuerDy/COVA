"""Project completion observations without adding evidence permissions."""
from contract_evidence.evidence.model.evidence_failure_projection import _Mapping, _Unavailable
from contract_evidence.source.source_index import _attrs, _node_kind


class _CompletionMapping(_Mapping):
    def condition_guard(self, ast_id, code, function):
        node = self.node(ast_id)
        if node['kind'] == 'IfStatement':
            return self.guard(ast_id, 'if', code, function)
        raw = self.projection.raw_nodes[self.path].get(ast_id, {})
        if _node_kind(raw) == 'ExpressionStatement':
            raw = raw.get('expression', next(iter(raw.get('children', [])), {}))
            node = self.node(raw.get('id'), 'FunctionCall')
        if _node_kind(raw) != 'FunctionCall':
            raise _Unavailable
        callee = raw.get('expression', next(iter(raw.get('children', [])), {}))
        kind = _attrs(callee).get('name', _attrs(callee).get('value'))
        if kind not in ('require', 'assert'):
            raise _Unavailable
        guards = [g for g in self.projection.selected['guards'] if g['code_id'] == code
                  and g['kind'] == kind and len(g['source_refs']) == 1
                  and g['source_refs'][0]['file'] == self.path
                  and g['source_refs'][0]['start'] == node['start']]
        if len(guards) != 1:
            raise _Unavailable
        end = guards[0]['source_refs'][0]['end']
        if self.index['source'][min(end, node['end']):max(end, node['end'])].strip(' ;\t\n\r'):
            raise _Unavailable
        identifier = self.opaque('G', guards[0]['id'])
        fact = self.fact(identifier, 'guard', function)
        if fact.get('guard_kind') != kind:
            raise _Unavailable
        return identifier

    def owned(self, operation):
        for candidate in self.packet['candidates']:
            if candidate.get('category') != 'SWC-104' or not self.required <= set(candidate.get('evidence_ids', [])):
                continue
            if not any(self.facts[k].get('kind') == 'report' and operation in self.facts[k].get('operation_ids', [])
                       for k in candidate['evidence_ids'] if k in self.facts):
                continue
            if all([r['indexed_operation_count'] for r in candidate.get('operation_inventory', [])
                    if r['function_id'] == function] == [count] for function, count in self.inventories.items()):
                return
        raise _Unavailable

    def context(self, raw):
        code, function, _ = self.function(raw['function_ast_id'])
        operation = self.operation(raw['operation_ast_id'], function, 'external_call')
        trace = dict(backend='compiler_ast', scope='terminal_failure_context',
            context_shape=raw['context_shape'], scope_functions=[],
            caller_reference_count=raw['caller_reference_count'], callers=[], modifiers=[],
            precondition_ids=[self.condition_guard(k, code, function) for k in raw['precondition_ast_ids']],
            argument_operation_ids=[self.operation(k, function) for k in raw['argument_operation_ast_ids']])
        for row in raw['scope_functions']:
            c, f, d = self.function(row['function_ast_id'])
            inventory = self.inventory(c, f, d)
            if set(inventory) != {self.operation(k, f) for k in row['operation_ast_ids']}:
                raise _Unavailable
            trace['scope_functions'].append(dict(function_id=f, operation_ids=inventory))
        for row in raw['callers']:
            c, f, _ = self.function(row['function_ast_id'])
            tc, tf, _ = self.function(row['target_function_ast_id'])
            definition = self.projection.raw_nodes[self.path][row['target_function_ast_id']]
            parameters = definition.get('parameters', next((n for n in definition.get('children', [])
                if _node_kind(n) == 'ParameterList'), {}))
            parameters = parameters.get('parameters', parameters.get('children', []))
            trace['callers'].append(dict(function_id=f, target_function_id=tf,
                target_symbol_id=self.opaque('V', self.projection.ast_key(self.path, row['target_function_ast_id'])),
                parameter_symbol_ids=[self.opaque('V', self.projection.ast_key(self.path, p['id'])) for p in parameters],
                operation_id=self.operation(row['call_ast_id'], f, 'call'),
                call_relation_id=self.relation(row['call_ast_id'], c, f, tc, tf),
                precondition_ids=[self.condition_guard(k, c, f) for k in row['precondition_ast_ids']],
                prefix_effect_ids=[self.operation(k, f) for k in row['prefix_effect_ast_ids']]))
        for row in raw['modifiers']:
            c, f, _ = self.function(row['function_ast_id'])
            mc, mf, _ = self.function(row['definition_ast_id'])
            trace['modifiers'].append(dict(applied_function_id=f,
                guard_id=self.guard(row['invocation_ast_id'], 'modifier_application', c, f), function_id=mf,
                precondition_ids=[self.condition_guard(k, mc, mf) for k in row['precondition_ast_ids']]))
        self.owned(operation)
        return operation, trace

    def predicate(self, raw):
        code, function, declaration = self.function(raw['entry_ast_id'])
        hc, helper, hd = self.function(raw['helper_ast_id'])
        operation = self.operation(raw['operation_ast_id'], function, 'external_call')
        from contract_evidence.verification.core.evidence_grounding import _invoked_success_operation
        native = self.facts[operation]
        invoked = _invoked_success_operation(native.get('expression', {}))
        channels = [f for f in self.facts.values() if f.get('kind') == 'call_relation'
                    and (f.get('function_id'), f.get('order'), f.get('control_path')) ==
                        (function, native.get('order'), native.get('control_path'))
                    and f.get('binding_basis') == 'compiler_ast' and f.get('resolution') == 'external_boundary'
                    and f.get('external_boundary', {}).get('operation') == invoked
                    and f.get('external_boundary', {}).get('failure_reporting') == 'success_flag']
        if len(channels) != 1:
            raise _Unavailable
        channel = self.fact(channels[0]['id'], 'call_relation', function)['id']
        trace = dict(backend='compiler_ast', scope='completed_entry_predicate',
            entry_shape=raw['entry_shape'], query_shape=raw['query_shape'], helper_shape=raw['helper_shape'],
            entry_function_id=function, query_operation_id=self.operation(raw['query_ast_id'], function, 'call'),
            call_relation_id=self.relation(raw['query_ast_id'], code, function, hc, helper),
            native_call_relation_id=channel,
            helper_function_id=helper,
            helper_symbol_id=self.opaque('V', self.projection.ast_key(self.path, raw['helper_ast_id'])),
            predicate_guard_id=self.condition_guard(raw['predicate_ast_id'], code, function),
            predicate_operation_id=self.operation(raw['predicate_ast_id'], function, 'call'),
            helper_return_ids=[self.guard(k, 'return', hc, helper) for k in raw['helper_return_ast_ids']],
            entry_operation_ids=self.inventory(code, function, declaration),
            helper_operation_ids=self.inventory(hc, helper, hd), modifiers=[])
        for row in raw['modifiers']:
            mc, mf, md = self.function(row['definition_ast_id'])
            trace['modifiers'].append(dict(guard_id=self.guard(row['invocation_ast_id'], 'modifier_application', code, function),
                function_id=mf, operation_ids=self.inventory(mc, mf, md)))
        self.owned(operation)
        return operation, trace


def attach_completions(projection, packet):
    from contract_evidence.compiler.compiler_failure_context import analyze_failure_contexts
    from contract_evidence.compiler.compiler_predicate_completion import analyze_predicate_completions
    for path, file in projection.aligned['files'].items():
        for producer, method, field in ((analyze_failure_contexts, 'context', 'failure_context'),
                                       (analyze_predicate_completions, 'predicate', 'predicate_completions')):
            for raw in producer(file['source'], file['index']):
                mapping = _CompletionMapping(projection, packet, path)
                try:
                    operation, trace = getattr(mapping, method)(raw)
                except _Unavailable:
                    continue
                if field == 'predicate_completions':
                    # A source observation may exceed the selected packet's
                    # typed representation. Withhold this optional certificate
                    # instead of making an otherwise valid analysis fail.
                    from contract_evidence.verification.execution.evidence_predicate_completion import validate_completions
                    proposed = dict(mapping.facts[operation], predicate_completions=[trace])
                    try:
                        validate_completions(proposed, mapping.facts)
                    except (ValueError, KeyError, TypeError, AttributeError):
                        continue
                    mapping.facts[operation].setdefault(field, []).append(trace)
                else:
                    mapping.facts[operation][field] = trace
