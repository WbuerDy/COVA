"""A free blockhash call needs compiler identity, including in AST fragments."""
import copy
import json
import subprocess
import unittest

from contract_evidence.compiler.compiler_builtins import hash_builtin_role
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from contract_evidence.verification.effects.evidence_randomness import randomness_relations
from contract_evidence.source.source_index import _ast_walk, _attrs, _node_kind
from tests.collection.test_candidate_discovery_randomness import ROOT, compiler_record
from tests.evidence.model.test_evidence_packet import record


SOURCE = '''pragma solidity ^0.4.24;contract C{
%s
function f(uint guess)public payable{
uint draw=uint(blockhash(1))%%2;
if(guess==draw){msg.sender.transfer(2 ether);}
}}'''
SHADOW = 'function blockhash(uint h)internal view returns(bytes32){return bytes32(h);}'
LABELS = ['SWC-120', 'no_target']


def compiled(shadow=False, legacy=False):
    item = compiler_record(SOURCE % (SHADOW if shadow else ''), legacy=legacy,
                           reports=[('SWC-120', 'blockhash(1)')])
    item['compiler_ast']['provenance']['compiler'] = {'version': '0.4.26'}
    return item


def caller_fragment(item):
    item['compiler_ast']['ast'] = next(n for n, _ in _ast_walk(item['compiler_ast']['ast'])
        if _node_kind(n) == 'FunctionDefinition' and _attrs(n).get('name') == 'f')
    return item


def projected(item):
    packet = prepare_evidence(item, LABELS)['packet']
    rows = randomness_relations(packet, packet['candidates'][0])
    return packet, rows


def free_callee(item):
    return next(n for n, _ in _ast_walk(item['compiler_ast']['ast'])
                if _node_kind(n) == 'Identifier'
                and _attrs(n).get('name', _attrs(n).get('value')) == 'blockhash')


class FreeBlockhashIdentityTests(unittest.TestCase):
    def test_user_function_never_becomes_native_when_its_declaration_is_omitted(self):
        for legacy in (False, True):
            for fragment in (False, True):
                with self.subTest(legacy=legacy, fragment=fragment):
                    item = compiled(shadow=True, legacy=legacy)
                    if fragment:
                        caller_fragment(item)
                    packet, rows = projected(item)
                    self.assertEqual(rows, [])
                    self.assertTrue(any(f['kind'] == 'call_relation'
                        and f.get('target_function_ids') and f.get('resolution') ==
                            ('lexical_candidate' if fragment else 'resolved') for f in packet['evidence']))

    def test_native_modern_identity_survives_fragment_but_legacy_requires_full_unit(self):
        for legacy in (False, True):
            for fragment in (False, True):
                with self.subTest(legacy=legacy, fragment=fragment):
                    item = compiled(legacy=legacy)
                    if fragment:
                        caller_fragment(item)
                    packet, rows = projected(item)
                    expected = not (legacy and fragment)
                    self.assertEqual(bool(rows), expected)
                    self.assertEqual(any(f['kind'] == 'call_relation' and f.get('resolution') == 'unresolved'
                                         for f in packet['evidence']), not expected)

    def test_lexical_name_alone_grants_no_native_identity(self):
        for shadow in (False, True):
            item = record(SOURCE % (SHADOW if shadow else ''), [('SWC-120', 'blockhash(1)')])
            packet, rows = projected(item)
            self.assertEqual(rows, [])
            def native(value):
                if isinstance(value, dict):
                    return value == {'kind': 'builtin', 'role': 'blockhash'} or any(native(v) for v in value.values())
                return isinstance(value, list) and any(native(v) for v in value)
            self.assertFalse(native(packet['evidence']))
            self.assertTrue(any(f['kind'] == 'call_relation' for f in packet['evidence']))

    def test_modern_exact_type_is_required_and_concrete_target_overrides_it(self):
        callee = free_callee(compiled())
        self.assertEqual(hash_builtin_role(callee), 'blockhash')
        for field in ('typeIdentifier', 'typeString'):
            changed = copy.deepcopy(callee)
            changed['typeDescriptions'].pop(field)
            self.assertIsNone(hash_builtin_role(changed))
        user = free_callee(compiled(shadow=True))
        self.assertIsNone(hash_builtin_role(user))
        self.assertIsNone(hash_builtin_role(callee, {'nodeType': 'FunctionDefinition'}))
        self.assertIsNone(hash_builtin_role(free_callee(compiled(legacy=True))))

    def test_legacy_complete_unit_requires_known_compiler_and_matching_signature(self):
        for field in ('compiler', 'unsupported_compiler', 'signature', 'reference'):
            with self.subTest(field=field):
                item = compiled(legacy=True)
                if field == 'compiler':
                    item['compiler_ast']['provenance'].pop('compiler')
                elif field == 'unsupported_compiler':
                    item['compiler_ast']['provenance']['compiler']['version'] = '0.4.23'
                elif field == 'signature':
                    free_callee(item)['attributes']['type'] = 'function (uint256) pure returns (bytes32)'
                else:
                    free_callee(item)['attributes']['referencedDeclaration'] = 3
                self.assertEqual(projected(item)[1], [])

    def test_legacy_omitted_declaration_with_sourceunit_shell_is_not_complete(self):
        item = compiled(shadow=True, legacy=True)
        contract = next(n for n, _ in _ast_walk(item['compiler_ast']['ast']) if _node_kind(n) == 'ContractDefinition')
        contract['children'] = [n for n in contract['children']
                                if not (_node_kind(n) == 'FunctionDefinition' and _attrs(n).get('name') == 'blockhash')]
        self.assertEqual(projected(item)[1], [])
        item = compiled(legacy=True)
        root = item['compiler_ast']['ast']
        root['children'] = [n for n in root['children'] if _node_kind(n) != 'PragmaDirective']
        self.assertEqual(projected(item)[1], [])

    def test_legacy_inheritance_disables_positive_reference_fallback(self):
        source = (SOURCE % '').replace('contract C{', 'contract Base{} contract C is Base{')
        item = compiler_record(source, legacy=True, reports=[('SWC-120', 'blockhash(1)')])
        item['compiler_ast']['provenance']['compiler'] = {'version': '0.4.26'}
        self.assertEqual(projected(item)[1], [])
        contract = next(n for n, _ in _ast_walk(item['compiler_ast']['ast'])
                        if _node_kind(n) == 'ContractDefinition' and _attrs(n).get('name') == 'C')
        contract['children'] = [n for n in contract['children'] if _node_kind(n) != 'InheritanceSpecifier']
        self.assertEqual(projected(item)[1], [])

    def test_function_pointer_shadow_never_gains_native_identity(self):
        source = (SOURCE % 'function helper(uint h)internal view returns(bytes32){return bytes32(h);}')
        source = source.replace('uint draw=', 'function(uint)internal view returns(bytes32) blockhash=helper;uint draw=')
        for legacy in (False, True):
            item = compiler_record(source, legacy=legacy, reports=[('SWC-120', 'blockhash(1)')])
            self.assertEqual(projected(item)[1], [])
            self.assertEqual(projected(caller_fragment(copy.deepcopy(item)))[1], [])
            # Keep the SourceUnit shell but omit the local declaration. The
            # remaining source still declares blockhash, so no identity follows.
            function = next(n for n, _ in _ast_walk(item['compiler_ast']['ast'])
                if _node_kind(n) == 'FunctionDefinition' and _attrs(n).get('name') == 'f')
            body = function.get('body') or next(n for n in function['children'] if _node_kind(n) == 'Block')
            statements = 'children' if legacy else 'statements'
            body[statements] = body[statements][1:]
            self.assertEqual(projected(item)[1], [])

    def test_actual_legacy_0424_native_call_preserves_identity(self):
        source = SOURCE % ''
        filename = 'PRIVATE_FILE_CANARY.sol'
        standard = dict(language='Solidity', sources={filename: {'content': source}},
            settings={'outputSelection': {'*': {'': ['legacyAST']}}})
        run = subprocess.run([str(ROOT / '.local-runtime/solcx/solc-v0.4.24'), '--standard-json'],
            input=json.dumps(standard), text=True, capture_output=True, check=True, timeout=10)
        output = json.loads(run.stdout)
        self.assertFalse([e for e in output.get('errors', []) if e.get('severity') == 'error'])
        item = record(source, [('SWC-120', 'blockhash(1)')],
                      compiler_ast={'ast': output['sources'][filename]['legacyAST']})
        item['compiler_ast']['provenance']['compiler'] = {'version': '0.4.24'}
        self.assertTrue(projected(item)[1])

    def test_legacy_import_text_veto_survives_an_omitted_import_ast_node(self):
        source = (SOURCE % '').replace('contract C{', 'import "Other.sol"; contract C{')
        filename = 'PRIVATE_FILE_CANARY.sol'
        standard = dict(language='Solidity', sources={filename: {'content': source},
            'Other.sol': {'content': 'pragma solidity ^0.4.24;contract Other{}'}},
            settings={'outputSelection': {'*': {'': ['legacyAST']}}})
        run = subprocess.run([str(ROOT / '.local-runtime/solcx/solc-v0.4.26'), '--standard-json'],
            input=json.dumps(standard), text=True, capture_output=True, check=True, timeout=10)
        output = json.loads(run.stdout)
        self.assertFalse([e for e in output.get('errors', []) if e.get('severity') == 'error'])
        ast = output['sources'][filename]['legacyAST']
        item = record(source, [('SWC-120', 'blockhash(1)')], compiler_ast={'ast': ast})
        item['compiler_ast']['provenance']['compiler'] = {'version': '0.4.26'}
        self.assertEqual(projected(item)[1], [])
        item['compiler_ast']['ast']['children'] = [n for n in ast['children'] if _node_kind(n) != 'ImportDirective']
        self.assertEqual(projected(item)[1], [])


if __name__ == '__main__':
    unittest.main()
