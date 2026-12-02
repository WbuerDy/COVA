"""Old compiler hash references require complete local declaration identity."""
from tests.support.paths import PROJECT_ROOT
import copy
import hashlib
import json
import subprocess
import unittest

from contract_evidence.compiler.compiler_builtins import hash_builtin_role
from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.source.source_index import _ast_walk, _attrs, _node_kind, build_program_index
from tests.evidence.model.test_evidence_packet import record


ROOT = PROJECT_ROOT
CALLER = 'function f(address a) public {a.call(sha3("go()"));}'
SOURCE = 'pragma solidity ^0.4.24; contract C {' + CALLER + '}'
INHERITED = ('pragma solidity ^0.4.24; contract Base {uint n;} '
             'contract Left is Base {} contract Right is Base {} '
             'contract C is Left, Right {' + CALLER + '}')


def compiled(source=SOURCE, version='0.4.26', *, extra_sources=None, modern=False):
    filename = 'PRIVATE_FILE_CANARY.sol'
    sources = {filename: {'content': source}, **(extra_sources or {})}
    form = 'ast' if modern else 'legacyAST'
    standard = dict(language='Solidity', sources=sources,
                    settings={'outputSelection': {'*': {'': [form]}}})
    run = subprocess.run([str(ROOT / '.local-runtime/solcx' / ('solc-v' + version)), '--standard-json'],
                         input=json.dumps(standard), text=True, capture_output=True,
                         check=True, timeout=10)
    output = json.loads(run.stdout)
    errors = [e for e in output.get('errors', []) if e.get('severity') == 'error']
    if errors:
        raise AssertionError(errors)
    item = record(source, [('SWC-104', 'a.call(')],
                  compiler_ast={'ast': output['sources'][filename][form]})
    item['compiler_ast']['provenance']['compiler'] = {'version': version}
    return item


def named_nodes(item, kind, name=None):
    return [node for node, _ in _ast_walk(item['compiler_ast']['ast'])
            if _node_kind(node) == kind and (name is None or
                _attrs(node).get('name', _attrs(node).get('value')) == name)]


def role(item):
    index = build_program_index(item['source'], hashlib.sha256(item['source'].encode()).hexdigest(),
                                item['compiler_ast'])
    callee = named_nodes(item, 'Identifier', 'sha3')[-1]
    return hash_builtin_role(callee, index=index)


def packet(item):
    result = prepare_evidence(item, ['SWC-104', 'no_target'])['packet']
    validate_packet(result)
    return result


class LegacySha3IdentityTests(unittest.TestCase):
    def test_actual_supported_compilers_remove_phantom_hash_dependency(self):
        # A return signature without the complete native identity used to leave
        # sha3 as a symbol and manufacture an unresolved helper dependency.
        for version in ('0.4.24', '0.4.25', '0.4.26'):
            with self.subTest(version=version):
                item = compiled(version=version)
                callee = named_nodes(item, 'Identifier', 'sha3')[0]
                self.assertGreater(_attrs(callee)['referencedDeclaration'], item['compiler_ast']['ast']['id'])
                p = packet(item)
                call = next(f for f in p['evidence'] if f.get('operation') == 'external_call')
                self.assertEqual(call['expression']['arguments'][0]['callee'],
                                 {'kind': 'builtin', 'role': 'keccak256'})
                self.assertFalse(any(f['kind'] == 'call_relation' and f.get('resolution') == 'unresolved'
                                     for f in p['evidence']))

    def test_complete_local_diamond_inheritance_keeps_native_hash_identity(self):
        for version in ('0.4.24', '0.4.25', '0.4.26'):
            with self.subTest(version=version):
                self.assertEqual(role(compiled(INHERITED, version)), 'keccak256')

    def test_native_hash_keeps_effectful_argument_helper_dependency(self):
        source = ('pragma solidity ^0.4.24; contract C {uint n;'
                  'function next()internal returns(uint){n+=1;return n;}'
                  'function f(address a)public{a.call(sha3(next()));}}')
        p = packet(compiled(source))
        call = next(f for f in p['evidence'] if f.get('operation') == 'external_call')
        hashed = call['expression']['arguments'][0]
        self.assertEqual(hashed['callee'], {'kind': 'builtin', 'role': 'keccak256'})
        self.assertEqual(hashed['arguments'][0]['callee']['kind'], 'symbol')
        relations = [f for f in p['evidence'] if f['kind'] == 'call_relation']
        self.assertFalse(any(f['resolution'] == 'unresolved' for f in relations))
        helpers = [f for f in relations if f['resolution'] == 'resolved']
        self.assertEqual(len(helpers), 1)
        self.assertEqual(len(helpers[0]['target_function_ids']), 1)

    def test_user_sha3_with_same_signature_is_never_native(self):
        source = ('pragma solidity ^0.4.24; contract C {'
                  'function sha3() internal pure returns(bytes32){return bytes32(7);}'
                  'function f(address a) public {a.call(sha3());}}')
        item = compiled(source)
        self.assertIsNone(role(item))
        for omitted in ('function', 'fragment'):
            changed = copy.deepcopy(item)
            if omitted == 'function':
                contract = named_nodes(changed, 'ContractDefinition')[0]
                contract['children'] = [n for n in contract['children']
                                        if _attrs(n).get('name') != 'sha3']
            else:
                changed['compiler_ast']['ast'] = named_nodes(changed, 'FunctionDefinition', 'f')[0]
            self.assertIsNone(role(changed))

    def test_omitted_unrelated_member_disables_complete_unit_claim(self):
        item = compiled(SOURCE.replace('contract C {', 'contract C {function omitted() public {}'))
        contract = named_nodes(item, 'ContractDefinition')[0]
        contract['children'] = [n for n in contract['children'] if _attrs(n).get('name') != 'omitted']
        self.assertIsNone(role(item))

    def test_local_shadow_declaration_omitted_from_body_still_vetoes_native(self):
        source = ('pragma solidity ^0.4.24; contract C {'
                  'function helper()internal pure returns(bytes32){return bytes32(7);}'
                  'function f(address a) public {'
                  'function()internal pure returns(bytes32) sha3=helper;a.call(sha3());}}')
        item = compiled(source)
        self.assertIsNone(role(item))
        body = next(n for n in named_nodes(item, 'FunctionDefinition', 'f')[0]['children']
                    if _node_kind(n) == 'Block')
        body['children'] = body['children'][1:]
        self.assertIsNone(role(item))

    def test_sourceunit_and_caller_fragments_are_not_native_identity(self):
        for fragment in ('function', 'pragma', 'source_range'):
            with self.subTest(fragment=fragment):
                item = compiled()
                if fragment == 'function':
                    item['compiler_ast']['ast'] = named_nodes(item, 'FunctionDefinition', 'f')[0]
                elif fragment == 'pragma':
                    item['compiler_ast']['ast']['children'] = [n for n in item['compiler_ast']['ast']['children']
                                                              if _node_kind(n) != 'PragmaDirective']
                else:
                    item['compiler_ast']['ast']['src'] = '1:20:0'
                self.assertIsNone(role(item))

    def test_omitted_local_base_or_inheritance_specifier_stays_unknown(self):
        for omitted in ('base', 'specifier', 'base_name'):
            with self.subTest(omitted=omitted):
                item = compiled(INHERITED)
                if omitted == 'base':
                    root = item['compiler_ast']['ast']
                    root['children'] = [n for n in root['children'] if _attrs(n).get('name') != 'Base']
                elif omitted == 'specifier':
                    contract = named_nodes(item, 'ContractDefinition', 'C')[0]
                    contract['children'] = [n for n in contract['children']
                                            if _node_kind(n) != 'InheritanceSpecifier']
                else:
                    named_nodes(item, 'InheritanceSpecifier')[0]['children'] = []
                self.assertIsNone(role(item))

    def test_unresolved_or_inconsistent_inheritance_references_stay_unknown(self):
        for broken in ('base_reference', 'linearization', 'missing_ancestor', 'cycle'):
            with self.subTest(broken=broken):
                item = compiled(INHERITED)
                target = named_nodes(item, 'ContractDefinition', 'C')[0]
                if broken == 'base_reference':
                    named_nodes(item, 'InheritanceSpecifier')[0]['children'][0]['attributes']['referencedDeclaration'] = 999999
                elif broken == 'linearization':
                    target['attributes']['linearizedBaseContracts'].append(999999)
                elif broken == 'missing_ancestor':
                    target['attributes']['linearizedBaseContracts'] = [target['id']]
                else:
                    base = named_nodes(item, 'ContractDefinition', 'Base')[0]
                    base['attributes']['linearizedBaseContracts'].append(target['id'])
                self.assertIsNone(role(item))

    def test_import_stays_unknown_even_if_import_ast_node_is_omitted(self):
        source = SOURCE.replace('contract C', 'import "Other.sol"; contract C')
        item = compiled(source, extra_sources={'Other.sol': {'content': 'pragma solidity ^0.4.24;contract Other{}'}})
        self.assertIsNone(role(item))
        root = item['compiler_ast']['ast']
        root['children'] = [n for n in root['children'] if _node_kind(n) != 'ImportDirective']
        self.assertIsNone(role(item))

    def test_wrong_compiler_signature_reference_or_type_identifier_is_not_native(self):
        for broken in ('compiler', 'version', 'signature', 'reference', 'type_identifier'):
            with self.subTest(broken=broken):
                item = compiled()
                attrs = _attrs(named_nodes(item, 'Identifier', 'sha3')[0])
                if broken == 'compiler':
                    item['compiler_ast']['provenance'].pop('compiler')
                elif broken == 'version':
                    item['compiler_ast']['provenance']['compiler']['version'] = '0.4.23'
                elif broken == 'signature':
                    attrs['type'] = 'function (uint256) pure returns (bytes32)'
                elif broken == 'reference':
                    attrs['referencedDeclaration'] = 3
                else:
                    attrs['typeDescriptions'] = {'typeIdentifier': 't_function_internal_pure$_$returns$_t_bytes32_$'}
                self.assertIsNone(role(item))

    def test_sibling_homonym_conservatively_disables_legacy_fallback(self):
        source = SOURCE + 'contract Other {function sha3()internal pure returns(bytes32){return bytes32(7);}}'
        self.assertIsNone(role(compiled(source)))

    def test_modern_builtin_identity_still_survives_a_fragment(self):
        item = compiled(modern=True)
        item['compiler_ast']['ast'] = named_nodes(item, 'FunctionDefinition', 'f')[0]
        self.assertEqual(role(item), 'keccak256')


if __name__ == '__main__':
    unittest.main()
