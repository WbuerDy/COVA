"""Compiler/source-bound units must not invent sinks or arithmetic protection."""
import copy
import hashlib
import unittest

from tests.source.test_structure_blind_spots import program
from contract_evidence.source.source_index import build_program_index, _ast_walk, _attrs, _node_kind
from contract_evidence.source.semantic_dependencies import build_semantic_graph
from contract_evidence.source.blind_spots import structure_blind_spots
from contract_evidence.source.blind_spots.context import Context
from contract_evidence.source.blind_spots.arithmetic import fingerprint
from contract_evidence.source.blind_spots.literals import zero_denomination
from contract_evidence.source.blind_spots.builtins import native_call


class DenominationLiteralTests(unittest.TestCase):
    def inspect(self, index):
        graph = build_semantic_graph(index, 'contract.sol')
        return Context(index, 'contract.sol', graph), graph, structure_blind_spots(index, 'contract.sol', graph)

    def rewrite_literal(self, index, update, source=None):
        artifact = copy.deepcopy(index['compiler_ast'])
        literal = next(n for n, _ in _ast_walk(artifact['ast'])
                       if _node_kind(n) == 'Literal' and _attrs(n).get('subdenomination'))
        update(literal)
        source = index['source'] if source is None else source
        snapshot = hashlib.sha256(source.encode()).hexdigest()
        artifact['provenance']['snapshot_id'] = snapshot
        artifact['provenance']['input_source']['sha256'] = snapshot
        return build_program_index(source, snapshot, artifact)

    def assert_complete(self, ctx):
        self.assertTrue(ctx.valid)
        self.assertTrue(ctx.scopes)
        self.assertTrue(all(scope['complete'] for scope in ctx.scopes.values()),
                        [scope['reasons'] for scope in ctx.scopes.values()])

    def test_blockhash_guard_with_units_has_real_pending_bs3_sink_and_witness(self):
        for legacy in (False, True):
            for body in ('bytes32 answer=blockhash(n); if(answer==bytes32(n)){a.transfer(2 ether);}',
                         'if(uint(blockhash(n))%2==0){a.transfer(2 ether);}'):
                with self.subTest(legacy=legacy, body=body):
                    ctx, graph, result = self.inspect(program(body, legacy=legacy))
                    self.assert_complete(ctx)
                    hits = [h for h in result['hits'] if h['rule_id'] == 'BS3']
                    self.assertEqual(len(hits), 1)
                    hit = hits[0]
                    self.assertEqual(hit['status'], 'pending')
                    sink = graph['nodes'][hit['sink_id']]
                    self.assertEqual(ctx.index['source'][sink['start']:sink['end']], 'a.transfer(2 ether)')
                    self.assertIn('structured_guard_controls_sink', {w['kind'] for w in hit['witnesses']})
                    self.assertIn('environment_dataflow', {w['kind'] for w in hit['witnesses']})

    def test_compiler_currency_and_time_coefficients_are_admitted(self):
        cases = [
            ('0.4.26', unit, coefficient) for unit in
            ('wei', 'szabo', 'finney', 'ether', 'seconds', 'minutes', 'hours', 'days', 'weeks', 'years')
            for coefficient in ('2', '2e3')
        ] + [('0.4.26', 'ether', x) for x in ('2.5', '.5', '2.', '2E3', '2e-1')]
        cases += [('0.4.26', 'wei', '0x02')]
        cases += [('0.8.28', unit, '2') for unit in ('wei', 'gwei', 'ether', 'seconds', 'minutes', 'hours', 'days', 'weeks')]
        cases += [('0.8.28', 'wei', '2_000'), ('0.8.28', 'ether', '.5')]
        for version, unit, coefficient in cases:
            for legacy in ((False, True) if version == '0.4.26' else (False,)):
                with self.subTest(version=version, unit=unit, coefficient=coefficient, legacy=legacy):
                    ctx, _, result = self.inspect(program('if(block.number>n){a.transfer(' + coefficient + ' ' + unit + ');}', version=version, legacy=legacy))
                    self.assert_complete(ctx)
                    self.assertTrue(any(h['rule_id'] == 'BS3' for h in result['hits']))

    def test_comment_separator_preserves_exact_numeric_coefficient(self):
        ctx, _, result = self.inspect(program('if(block.number>n){a.transfer(2 /* unit */ ether);}'))
        self.assert_complete(ctx)
        self.assertTrue(any(h['rule_id'] == 'BS3' for h in result['hits']))

    def test_mismatched_kind_coefficient_unit_and_span_refuse(self):
        for legacy in (False, True):
            index = program('if(block.number>n){a.transfer(2 ether);}', legacy=legacy)
            mutations = [
                lambda n: _attrs(n).__setitem__('value', '3'),
                lambda n: _attrs(n).__setitem__('subdenomination', 'wei'),
                lambda n: _attrs(n).__setitem__('subdenomination', None),
                lambda n: _attrs(n).__setitem__('subdenomination', 'rocks'),
                lambda n: _attrs(n).__setitem__('token' if legacy else 'kind', 'string'),
                lambda n: n.__setitem__('src', n['src'].replace(':7:', ':1:')),
            ]
            for mutation in mutations:
                with self.subTest(legacy=legacy, mutation=mutation):
                    ctx, _, result = self.inspect(self.rewrite_literal(index, mutation))
                    self.assertFalse(any(s['complete'] for s in ctx.scopes.values()))
                    self.assertFalse(result['hits'])
            # Even matching fabricated unit metadata and a fresh source hash
            # cannot turn an unknown suffix into the supported literal grammar.
            bad = self.rewrite_literal(index, lambda n: _attrs(n).__setitem__('subdenomination', 'rocks'),
                                       index['source'].replace('2 ether', '2 rocks'))
            self.assertFalse(self.inspect(bad)[2]['hits'])

    def test_metadata_cannot_attach_a_unit_to_a_plain_number(self):
        index = program('if(block.number>n){a.transfer(2 ether);}')
        source = index['source'].replace('2 ether', '2      ')
        bad = self.rewrite_literal(index, lambda n: None, source)
        self.assertFalse(self.inspect(bad)[2]['hits'])

    def test_nonstring_metadata_cannot_throw_or_claim_zero_and_guard_protection(self):
        for field, values in [('subdenomination', [[], {}, False, True, 0, 2, '']),
                              ('value', [[], {}, False, 0, 2, None]),
                              ('kind', [[], {}, False, 2, None])]:
            for value in values:
                for body in ('require(n>=2 wei); stored=n-2 ether;',
                             'if(block.number>n){a.transfer(0.0 ether);}'):
                    with self.subTest(field=field, value=value, body=body):
                        index = self.rewrite_literal(program(body),
                            lambda n: _attrs(n).__setitem__(field, value))
                        ctx, _, result = self.inspect(index)
                        self.assertFalse(any(s['complete'] for s in ctx.scopes.values()))
                        self.assertFalse(result['hits'])
                        self.assertTrue(result['refusals'])
                        literal = next(n for n in ctx.view.raw.values()
                                       if _node_kind(n) == 'Literal')
                        if field == 'value' or field == 'subdenomination' and value != '':
                            self.assertIsNone(fingerprint(literal))

    def test_version_inappropriate_units_and_missing_compiler_refuse(self):
        for unit, version in [('years', '0.8.28'), ('szabo', '0.7.6'), ('finney', '0.7.6'), ('ether', '9.0.0'), ('ether', None)]:
            index = program('if(block.number>n){a.transfer(2 ' + unit + ');}')
            index['compiler_ast']['provenance']['compiler']['version'] = version
            with self.subTest(unit=unit, version=version):
                self.assertFalse(self.inspect(index)[2]['hits'])
        index = program('if(block.number>n){a.transfer(2 gwei);}', version='0.8.28')
        index['compiler_ast']['provenance']['compiler']['version'] = '0.6.9'
        self.assertFalse(self.inspect(index)[2]['hits'])

    def test_zero_denominations_do_not_create_asset_risk(self):
        for legacy in (False, True):
            for coefficient in ('0', '0.0', '0e9', '0e9999', '0e-1', '0x00'):
                with self.subTest(legacy=legacy, coefficient=coefficient):
                    ctx, _, result = self.inspect(program('if(block.number>n){a.transfer(' + coefficient + ' ether);}', legacy=legacy))
                    self.assert_complete(ctx)
                    self.assertFalse(result['hits'])
        ctx, _, result = self.inspect(program('if(block.number>n){a.transfer(0.0_0 ether);}', version='0.8.28'))
        self.assert_complete(ctx)
        self.assertFalse(result['hits'])

    def test_grouped_and_nested_zero_denominations_do_not_create_asset_risk(self):
        for legacy in (False, True):
            for value in ('(0.0 ether)', '((0e9999 ether))', '(0x00 ether)'):
                with self.subTest(legacy=legacy, value=value):
                    ctx, _, result = self.inspect(program('if(block.number>n){a.transfer(' + value + ');}', legacy=legacy))
                    self.assert_complete(ctx)
                    self.assertFalse(result['hits'])

    def test_grouped_value_zero_check_preserves_native_calls_and_gas_options(self):
        cases = [('0.4.26', call) for call in
                 ('a.transfer(V);', 'a.send(V);', 'a.call.value(V).gas(50000)();',
                  'a.call.gas(50000).value(V)();', 'a.callcode.value(V).gas(50000)();')]
        cases += [('0.8.28', call) for call in
                  ('a.transfer(V);', 'a.send(V);', 'a.call{value:V,gas:50000}("");',
                   'a.call{gas:50000,value:V}("");')]
        for version, call in cases:
            for value, expected in [('((0.0 ether))', set()),
                                    ('((2 ether))', {'BS2', 'BS3'})]:
                with self.subTest(version=version, call=call, value=value):
                    ctx, _, result = self.inspect(program('if(block.number>n){' + call.replace('V', value) + '}', version=version))
                    self.assert_complete(ctx)
                    native = [role for n in ctx.view.raw.values() if (role := native_call(ctx, n))]
                    self.assertEqual(len(native), 1)
                    self.assertEqual(native[0]['role'], call[2:].split('(')[0].split('.')[0].split('{')[0])
                    self.assertEqual(ctx.check.text(native[0]['value']), value)
                    self.assertEqual({h['rule_id'] for h in result['hits'] if h['rule_id'] in {'BS2', 'BS3'}}, expected)
                    # A bool-return call retains its independent success-use rule.
                    self.assertEqual(any(h['rule_id'] == 'BS1' for h in result['hits']), '.transfer(' not in call)

    def test_zero_group_unwrap_requires_actual_scalar_source_binding(self):
        ctx, _, _ = self.inspect(program('a.transfer(((0.0 ether)));'))
        outer = min((n for n in ctx.view.raw.values() if _node_kind(n) == 'TupleExpression'),
                    key=lambda n: ctx.check.span(n)[0])
        self.assertTrue(zero_denomination(ctx, outer))
        self.assertFalse(zero_denomination(ctx, copy.deepcopy(outer)))
        original = dict(outer)
        for field, value in [('isInlineArray', True), ('components', None), ('components', True),
                             ('components', {}), ('components', []), ('components', [None]),
                             ('components', outer['components'] * 2), ('src', '0:1:0')]:
            with self.subTest(field=field, value=value):
                outer.clear()
                outer.update(original)
                outer[field] = value
                self.assertFalse(zero_denomination(ctx, outer))
        outer.clear()
        outer.update(original)
        literal = next(n for n in ctx.view.raw.values() if _node_kind(n) == 'Literal')
        for field, value in [('value', '2.0'), ('subdenomination', False), ('kind', 'string')]:
            attrs = _attrs(literal)
            previous = attrs[field]
            attrs[field] = value
            self.assertFalse(zero_denomination(ctx, outer))
            attrs[field] = previous
        # A matching forged range around the child has no parenthesis tokens.
        child = outer['components'][0]
        outer['src'] = child['src']
        ctx.check.ranges[outer['id']].update(src=child['src'],
                                           start=ctx.check.span(child)[0], end=ctx.check.span(child)[1])
        self.assertFalse(zero_denomination(ctx, outer))

    def test_tuple_array_and_type_conversion_are_not_zero_grouping(self):
        for body in ('a.transfer(([0.0 ether])[0]);',
                     '(uint x,uint y)=(0.0 ether,0.0 ether); a.transfer(x);',
                     'a.transfer(uint(0.0 ether));'):
            with self.subTest(body=body):
                ctx, _, _ = self.inspect(program(body))
                value = next(n for n in ctx.view.raw.values()
                             if _node_kind(n) == 'FunctionCall' and
                             ctx.check.text(n).startswith('a.transfer('))
                self.assertFalse(zero_denomination(ctx, value['arguments'][0]))

    def test_distinct_unit_fingerprints_cannot_claim_underflow_protection(self):
        index = program('require(n>=2 wei); stored=n-2 ether;')
        literals = [n for n, _ in _ast_walk(index['compiler_ast']['ast']) if _node_kind(n) == 'Literal']
        self.assertNotEqual(fingerprint(literals[0]), fingerprint(literals[1]))
        for body in ('require(n>=2 wei); stored=n-2 ether;', 'require(2 wei<=n); stored=n-2 ether;',
                     'uint x=n+2 ether; require(x>=2 wei); stored=x;'):
            ctx, _, result = self.inspect(program(body))
            self.assert_complete(ctx)
            self.assertFalse([h for h in result['hits'] if h['rule_id'] == 'BS4'])
            self.assertTrue(any(r['rule_id'] == 'BS4' and 'unresolved_numeric_guard_semantics' in r['reasons'] for r in result['refusals']))

    def test_matching_units_protect_and_unguarded_arithmetic_still_hits(self):
        for body in ('require(n>=2 ether); stored=n-2 ether;',
                     'uint x=n+2 ether; require(x>=2 ether); stored=x;'):
            ctx, _, result = self.inspect(program(body))
            self.assert_complete(ctx)
            self.assertFalse([h for h in result['hits'] if h['rule_id'] == 'BS4'])
            self.assertFalse([r for r in result['refusals'] if r['rule_id'] == 'BS4'])
        ctx, _, result = self.inspect(program('stored=n-2 ether;'))
        self.assert_complete(ctx)
        self.assertEqual(len([h for h in result['hits'] if h['rule_id'] == 'BS4']), 1)

    def test_lookalikes_unknown_modifiers_and_fallback_remain_unknown(self):
        sources = [
            program('if(block.number>n){a.transfer(2 ether);}', header='function f(address a,uint n) public guarded',
                    members='modifier guarded(){require(helper()); _;} function helper() internal returns(bool){return true;}'),
            program('require(block.number>n); a.transfer(2 ether);', members='function require(bool) internal {}'),
            program('if(block.number>0){msg.sender.transfer(2 ether);}', header='function() public payable'),
        ]
        for index in sources:
            result = self.inspect(index)[2]
            self.assertFalse(result['hits'])
            self.assertTrue(result['refusals'])
        from tests.source.test_semantic_dependencies import indexed
        source = ('pragma solidity 0.4.26; contract C {function transfer(uint) public {} '
                  'function f(C a,uint n) public {if(block.number>n){a.transfer(2 ether);}}}')
        index = indexed(source)
        index['compiler_ast']['provenance']['compiler'] = {'version': '0.4.26'}
        self.assertFalse(self.inspect(index)[2]['hits'])

    def test_plain_literals_preserve_existing_scope_checks(self):
        ctx, _, result = self.inspect(program('bool yes=true; uint x=2; require(yes); a.transfer(x);'))
        self.assert_complete(ctx)
        self.assertTrue(any(h['rule_id'] == 'BS2' for h in result['hits']))
        index = program('a.transfer(2);')
        for unit in (None, ''):
            artifact = copy.deepcopy(index['compiler_ast'])
            literal = next(n for n, _ in _ast_walk(artifact['ast']) if _node_kind(n) == 'Literal')
            _attrs(literal)['subdenomination'] = unit
            self.assert_complete(self.inspect(build_program_index(index['source'], index['snapshot_id'], artifact))[0])


if __name__ == '__main__':
    unittest.main()
