"""SWC-109 counterevidence must bind every reported write to its real reference."""
from tests.support.paths import PROJECT_ROOT
import json
from pathlib import Path
import tempfile
import unittest

import jsonschema
import xgrammar as xgr

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import bindings, constraints, validate_assessment
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.compiler.test_local_reference_projection import compiled_record, LABELS
from tests.evidence.model.test_evidence_packet import record
from scripts.analysis.prepare_compiler_ast import prepare_record
from contract_evidence.compiler.compiler_ast import seal
from contract_evidence.common.schema import digest
from contract_evidence.source.source_index import _ast_walk


def packet(body='Pair memory a;a.x=1;', quotes=None, extra=''):
    item, errors = compiled_record(body, extra=extra)
    if errors:
        raise AssertionError(errors)
    if quotes is not None:
        item['evidence'][0]['quotes'] = quotes
    return grounded.prepare_evidence(item, LABELS)['packet']


def rule(packet):
    return constraints(packet, packet['candidates'][0])


def initialized_packet(*, binding='Pair storage a=entries[key];', before='', after='', modifier='', extra='', transform=None):
    source = ('pragma solidity 0.4.26;contract C{struct Pair{uint x;uint y;}'
              'mapping(uint=>Pair) entries;Pair saved;bool flag;'
              'function f(uint key)public ' + modifier + '{' + binding + before + 'a.x=1;' + after + '}' + extra + '}')
    root = PROJECT_ROOT
    with tempfile.TemporaryDirectory() as tmp:
        item = prepare_record(record(source, [('SWC-109', 'a.x=1')]), root / '.local-runtime/solcx',
                              Path(tmp) / 'compile', compiler=root / '.local-runtime/solcx/solc-v0.4.26')
    if item['compiler_ast']['status'] != 'ok':
        raise AssertionError(item['compiler_ast'])
    if transform:
        for entry in item['compiler_ast']['files'].values():
            transform(entry['ast'])
            entry['ast_sha256'] = digest(entry['ast'])
        item['compiler_ast'] = seal(item['compiler_ast'])
    return grounded.prepare_evidence(item, LABELS)['packet']


class StorageCounterevidenceTests(unittest.TestCase):
    def accepts(self, packet, value, expected):
        schema = grounded.response_format(packet, LABELS)
        self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value), expected)
        grammar = output_constraint(schema, 'compact_grammar')['structured_outputs']['grammar']
        matcher = xgr.GrammarMatcher(xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar))
        self.assertEqual(matcher.accept_string(json.dumps(value, separators=(',', ':'))), expected)
        review = value['checks'][packet['candidates'][0]['id']]
        if expected:
            validate_assessment(packet, packet['candidates'][0], review)
            grounded.parse_checks(json.dumps(value), packet, LABELS)
        else:
            with self.assertRaises(ValueError):
                validate_assessment(packet, packet['candidates'][0], review)
            with self.assertRaises(ValueError):
                grounded.parse_checks(json.dumps(value), packet, LABELS)

    def test_compiler_memory_write_has_legal_not_met_on_all_four_transports(self):
        p = packet()
        reported = bindings(p, p['candidates'][0])['reported_operations']
        self.assertEqual(rule(p)['counterevidence_ids'], reported)
        self.assertTrue(reported)
        value = answer(p, risk='not_met', verdict='refuted')
        value['checks']['C1']['risk_observation'] = 'The reported member write is rooted in the compiler-bound local memory reference.'
        self.accepts(p, value, True)
        self.assertEqual(rule(p)['conditional_risk'], [])
        self.assertEqual(rule(p)['blocking_proofs'], [])

    def test_every_reported_operation_must_be_a_memory_write(self):
        for body, quotes, expected in [
            ('Pair memory a;Pair memory b;a.x=1;b.x=2;', ['a.x=1', 'b.x=2'], True),
            ('Pair memory a;Pair b;a.x=1;b.x=2;', ['a.x=1', 'b.x=2'], False),
            ('Pair memory a;Pair b;a.x=1;b.x=2;', ['b.x=2'], False),
        ]:
            with self.subTest(body=body, quotes=quotes):
                p = packet(body, quotes)
                # Explicitly bound aggregate: automatic multi-quote alignment
                # is conservative, while this test names both checked writes.
                p['candidates'][0]['alignment'] = 'aligned'
                for report in p['evidence']:
                    if report['kind'] == 'report':
                        report['alignment'] = 'aligned'
                self.assertEqual(bool(rule(p)['counterevidence_ids']), expected)

    def test_storage_initializer_presence_or_absence_is_not_counterevidence(self):
        for body in ('Pair a;a.x=1;', 'Pair storage a=saved;a.x=1;', 'Pair a;a=saved;a.x=1;'):
            p = packet(body)
            self.assertEqual(rule(p)['counterevidence_ids'], [])
            self.assertEqual(rule(p)['conditional_risk'], [])

    def test_complete_initialized_state_binding_has_legal_not_met(self):
        for binding in ('Pair storage a=entries[key];', 'Pair storage a=entries[0];'):
            p = initialized_packet(binding=binding)
            reported = bindings(p, p['candidates'][0])['reported_operations']
            self.assertEqual(rule(p)['counterevidence_ids'], reported)
            self.assertTrue(reported)
            self.accepts(p, answer(p, risk='not_met', verdict='refuted'), True)

    def test_initialized_binding_needs_complete_straight_line_no_rebinding_body(self):
        cases = [
            dict(binding='Pair a;'),
            dict(binding='Pair a;a=entries[key];'),
            dict(before='a=saved;'),
            dict(after='a=saved;'),
            dict(before='if(flag){saved.x=1;}'),
            dict(before='for(uint i=0;i<1;i++){saved.x=1;}'),
            dict(before='g();', extra='function g()internal{saved.x=2;}'),
            dict(before='assembly{sstore(0,1)}'),
            dict(modifier='m ', extra='modifier m(){_;}'),
        ]
        for kwargs in cases:
            with self.subTest(kwargs=kwargs):
                self.assertEqual(rule(initialized_packet(**kwargs))['counterevidence_ids'], [])

    def test_initialized_binding_cannot_survive_missing_certificate_or_write_inventory(self):
        for mutation in ('shape', 'inventory', 'initializer', 'changed_root', 'unknown'):
            p = initialized_packet()
            c = p['candidates'][0]
            entry = next(f for f in p['evidence'] if f['kind'] == 'function')
            init = next(f for f in p['evidence'] if f.get('operation') == 'write'
                        and f['expression'].get('operands', [{}])[0].get('role') == 'local')
            if mutation == 'shape':
                entry.pop('reference_binding_body', None)
            elif mutation == 'inventory':
                c['operation_inventory'][0]['indexed_operation_count'] += 1
            elif mutation == 'initializer':
                init['expression']['operands'][0]['id'] = 'V999'
            elif mutation == 'changed_root':
                init['expression']['operands'][1]['base']['role'] = 'referenced_symbol'
            else:
                init['expression']['operands'][1] = dict(kind='unknown_expression')
            self.assertEqual(rule(p)['counterevidence_ids'], [], mutation)

    def test_canonical_state_alias_requires_unambiguous_compiler_type_metadata(self):
        for mutation in ('missing', 'ambiguous', 'lexical_basis'):
            p = initialized_packet(binding='Pair storage a=entries[0];')
            reported = bindings(p, p['candidates'][0])['reported_operations']
            operation = next(f for f in p['evidence'] if f['id'] in reported)
            root = operation['expression']['operands'][0]
            while root['kind'] in ('member', 'index'):
                root = root['base']
            row = next(s for s in p['symbol_types'] if s['id'] == root['id'])
            if mutation == 'missing':
                p['symbol_types'].remove(row)
            elif mutation == 'ambiguous':
                row['status'] = 'ambiguous'
                row['types'] = [dict(type_family='mapping', type_basis='compiler_ast')]
            else:
                row['type_basis'] = 'lexical_declaration'
            self.assertEqual(rule(p)['counterevidence_ids'], [], mutation)

    def test_source_omissions_do_not_create_a_complete_reference_body(self):
        def omit_rebind(ast):
            for node, _ in _ast_walk(ast):
                if node.get('nodeType') == 'FunctionDefinition' and node.get('name') == 'f':
                    node['body']['statements'].pop(1)
        def omit_modifier(ast):
            for node, _ in _ast_walk(ast):
                if node.get('nodeType') == 'FunctionDefinition' and node.get('name') == 'f':
                    node['modifiers'] = []
        for kwargs in [dict(before='a=saved;', transform=omit_rebind),
                       dict(modifier='m ', extra='modifier m(){_;}', transform=omit_modifier)]:
            p = initialized_packet(**kwargs)
            self.assertEqual(rule(p)['counterevidence_ids'], [])
            self.assertFalse(any('reference_binding_body' in f for f in p['evidence']))

    def test_counterevidence_grants_refutation_without_forcing_an_output_state(self):
        for p in (packet(), initialized_packet()):
            self.accepts(p, answer(p), True)
            self.accepts(p, answer(p, risk='not_met', verdict='refuted'), True)
            self.assertFalse(any(o['kind'] == 'risk_relation' for o in grounded.gap_options(p, p['candidates'][0])))
        p = packet()
        next(s for s in p['symbol_types'] if 'local_reference' in s).pop('local_reference')
        gaps = grounded.gap_options(p, p['candidates'][0])
        self.assertTrue(any(o['kind'] == 'risk_relation' for o in gaps))
        gap = next(o for o in gaps if o['kind'] == 'risk_relation')
        self.accepts(p, answer(p, risk='unknown', verdict='insufficient', missing=[dict(gap, affects='risk')]), True)

    def test_missing_ambiguous_or_unrelated_symbol_metadata_cannot_refute_storage(self):
        for mutation in ('missing', 'ambiguous', 'different_id', 'lexical_basis', 'storage'):
            p = packet()
            row = next(s for s in p['symbol_types'] if 'local_reference' in s)
            if mutation == 'missing':
                row.pop('local_reference')
            elif mutation == 'ambiguous':
                row['status'] = 'ambiguous'
                row['types'] = [dict(type_family='struct', type_basis='compiler_ast')]
            elif mutation == 'different_id':
                row['id'] = 'V999'
            elif mutation == 'lexical_basis':
                row['type_basis'] = 'lexical_declaration'
            else:
                row['local_reference'].update(data_location='storage', declared_location='storage')
            self.assertEqual(rule(p)['counterevidence_ids'], [], mutation)

    def test_incomplete_reports_and_lexical_or_nested_effects_preserve_unknown(self):
        for mutation in ('ambiguous', 'missing_operation', 'unbound_report', 'deferred', 'lexical'):
            p = packet()
            c = p['candidates'][0]
            report = next(f for f in p['evidence'] if f['kind'] == 'report')
            operation = next(f for f in p['evidence'] if f['id'] in report['operation_ids'])
            if mutation == 'ambiguous':
                c['alignment'] = report['alignment'] = 'ambiguous'
            elif mutation == 'missing_operation':
                report['operation_ids'].append('O999')
            elif mutation == 'unbound_report':
                report['operation_ids'] = []
            elif mutation == 'deferred':
                c['deferred_evidence_ids'] = ['O999']
            else:
                operation['indexing_mode'] = 'lexical_fallback'
            self.assertEqual(rule(p)['counterevidence_ids'], [], mutation)
        for body, quote, extra in [
            ('Pair memory a;a.x=(saved.x=1);', 'a.x=(saved.x=1)', ''),
            ('Pair memory a;a.x=g();', 'a.x=g()', 'function g()internal returns(uint){saved.x=1;return 1;}'),
        ]:
            self.assertEqual(rule(packet(body, [quote], extra))['counterevidence_ids'], [])


if __name__ == '__main__':
    unittest.main()
