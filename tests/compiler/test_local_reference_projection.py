"""Local declaration facts must survive without inventing a runtime alias."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
import subprocess
import unittest

from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.evidence.model.evidence_groups import select_packet, render
from contract_evidence.evidence.protocol.evidence_grounded import instruction
from contract_evidence.source.source_index import _ast_walk, _attrs, _node_kind
from tests.evidence.model.test_evidence_packet import record


ROOT = PROJECT_ROOT
LABELS = ['SWC-109', 'no_target']


def compiled_record(body, *, legacy=False, version='0.4.26', extra=''):
    source = ('pragma solidity ' + version + ';contract C{struct Pair{uint x;uint y;}'
              'Pair saved;function f()public{' + body + '}' + extra + '}')
    filename = 'PRIVATE_FILE_CANARY.sol'
    form = 'legacyAST' if legacy else 'ast'
    standard = dict(language='Solidity', sources={filename: {'content': source}},
                    settings={'outputSelection': {'*': {'': [form]}}})
    run = subprocess.run([str(ROOT / '.local-runtime/solcx' / ('solc-v' + version)), '--standard-json'],
                         input=json.dumps(standard), text=True, capture_output=True, check=True, timeout=10)
    output = json.loads(run.stdout)
    errors = [e for e in output.get('errors', []) if e.get('severity') == 'error']
    if errors:
        return record(source, [('SWC-109', 'a.x=1')]), errors
    item = record(source, [('SWC-109', 'a.x=1')],
                  compiler_ast={'ast': output['sources'][filename][form]})
    return item, []


def projected(item):
    return prepare_evidence(item, LABELS)['packet']


def reference_rows(packet):
    return [s for s in packet['symbol_types'] if 'local_reference' in s]


class LocalReferenceProjectionTests(unittest.TestCase):
    def test_uninitialized_storage_and_memory_are_distinct_on_model_wire(self):
        for legacy in (False, True):
            packets = []
            for location, expected in [('', 'storage'), ('memory ', 'memory')]:
                item, errors = compiled_record('Pair ' + location + 'a;a.x=1;', legacy=legacy)
                self.assertFalse(errors)
                packet = projected(item)
                rows = reference_rows(packet)
                self.assertEqual(len(rows), 1)
                row = rows[0]
                self.assertEqual(row['type_family'], 'struct')
                self.assertEqual(row['local_reference'], dict(binding_basis='compiler_ast',
                    data_location=expected, declared_location=expected if location else 'default',
                    declaration_initializer_status='absent'))
                write = next(f for f in packet['evidence'] if f.get('operation') == 'write')
                self.assertEqual(write['expression']['operands'][0]['base']['id'], row['id'])
                self.assertEqual(reference_rows(select_packet(packet, ['C1'])), rows)
                validate_packet(packet)
                self.assertNotIn('Pair', json.dumps(packet))
                packets.append(render(packet, LABELS, instruction(packet)))
            self.assertNotEqual(*packets)

    def test_initialized_storage_keeps_existing_bound_state_path(self):
        for legacy in (False, True):
            item, _ = compiled_record('Pair storage a=saved;a.x=1;', legacy=legacy)
            packet = projected(item)
            self.assertEqual(reference_rows(packet), [])
            write = next(f for f in packet['evidence'] if f.get('operation') == 'state_write')
            self.assertEqual(write['expression']['operands'][0]['base']['role'], 'state')

    def test_initialized_memory_and_later_storage_assignment_are_not_current_pointer_claims(self):
        for body, location, status in [('Pair memory a=Pair(1,2);a.x=1;', 'memory', 'present'),
                                      ('Pair a;a=saved;a.x=1;', 'storage', 'absent')]:
            item, _ = compiled_record(body)
            rows = reference_rows(projected(item))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['local_reference']['data_location'], location)
            self.assertEqual(rows[0]['local_reference']['declaration_initializer_status'], status)
            self.assertNotIn('value', rows[0]['local_reference'])

    def test_scalar_and_struct_parameter_do_not_become_uninitialized_local_references(self):
        item, _ = compiled_record('uint a;a=1;', extra='function g(Pair a)internal{a.x=1;}')
        self.assertEqual(reference_rows(projected(item)), [])

    def test_missing_or_conflicting_compiler_reference_types_stay_unknown(self):
        for mutation in ('missing', 'conflicting'):
            item, _ = compiled_record('Pair a;a.x=1;')
            for node, _ in _ast_walk(item['compiler_ast']['ast']):
                attrs = _attrs(node)
                if attrs.get('name') == 'a' and _node_kind(node) in ('Identifier', 'VariableDeclaration'):
                    if mutation == 'missing':
                        attrs.pop('typeDescriptions', None)
                    elif _node_kind(node) == 'Identifier':
                        attrs['typeDescriptions']['typeIdentifier'] = 't_struct$_Pair_$6_memory_ptr'
                        attrs['typeDescriptions']['typeString'] = 'struct C.Pair memory'
            self.assertEqual(reference_rows(projected(item)), [])

    def test_missing_initializer_ast_cannot_claim_source_has_no_initializer(self):
        for legacy in (False, True):
            item, _ = compiled_record('Pair memory a=Pair(1,2);a.x=1;', legacy=legacy)
            for node, _ in _ast_walk(item['compiler_ast']['ast']):
                if _node_kind(node) != 'VariableDeclarationStatement':
                    continue
                if legacy:
                    node['children'] = [n for n in node['children'] if _node_kind(n) == 'VariableDeclaration']
                    node['attributes']['initialValue'] = None
                else:
                    node['initialValue'] = None
            rows = reference_rows(projected(item))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['local_reference']['declaration_initializer_status'], 'unknown')

    def test_modern_rejected_storage_declaration_cannot_gain_compiler_facts(self):
        for version in ('0.5.17', '0.8.33'):
            item, errors = compiled_record('Pair storage a;a.x=1;', version=version)
            self.assertTrue(errors)
            self.assertEqual(reference_rows(projected(item)), [])

    def test_absence_requires_an_explicit_null_initializer_marker(self):
        for legacy in (False, True):
            for mutation in ('missing', 'nonnull'):
                item, _ = compiled_record('Pair a;a.x=1;', legacy=legacy)
                for node, _ in _ast_walk(item['compiler_ast']['ast']):
                    if _node_kind(node) == 'VariableDeclarationStatement':
                        attrs = _attrs(node)
                        if mutation == 'missing':
                            attrs.pop('initialValue', None)
                        else:
                            attrs['initialValue'] = True
                rows = reference_rows(projected(item))
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]['local_reference']['declaration_initializer_status'], 'unknown')

    def test_reference_containers_keep_outer_type_and_default_location(self):
        for declaration, use, family in [('Pair[] a;', 'a.length=1', 'array'),
                                         ('bytes a;', 'a.length=1', 'bytes')]:
            item, errors = compiled_record(declaration + use + ';')
            self.assertFalse(errors)
            item['evidence'][0]['quotes'] = [use]
            rows = reference_rows(projected(item))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['type_family'], family)
            self.assertEqual(rows[0]['local_reference']['data_location'], 'storage')
            self.assertEqual(rows[0]['local_reference']['declaration_initializer_status'], 'absent')

    def test_metadata_validator_rejects_runtime_claims_or_nonreference_types(self):
        item, _ = compiled_record('Pair a;a.x=1;')
        packet = projected(item)
        self.assertEqual(len(reference_rows(packet)), 1)
        for field, value in [('data_location', 'state'), ('declaration_initializer_status', 'supported')]:
            bad = copy.deepcopy(packet)
            reference_rows(bad)[0]['local_reference'][field] = value
            with self.assertRaises(ValueError):
                validate_packet(bad)
        bad = copy.deepcopy(packet)
        reference_rows(bad)[0]['type_family'] = 'unsigned_integer'
        with self.assertRaises(ValueError):
            validate_packet(bad)


if __name__ == '__main__':
    unittest.main()
