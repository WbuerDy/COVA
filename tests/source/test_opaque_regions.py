"""Whole-source blind spots survive an empty warning inventory."""
import hashlib
import importlib
import unittest
from contract_evidence.source.source_index import build_program_index
from tests.source.test_semantic_dependencies import indexed


class OpaqueRegionTests(unittest.TestCase):
    def setUp(self):
        try:
            self.api = importlib.import_module('contract_evidence.source.opaque_regions')
        except ModuleNotFoundError:
            self.fail('opaque region API is not implemented')

    def test_modern_no_alert_assembly_and_unchecked_keep_owners(self):
        source = 'pragma solidity 0.8.28; contract C {function f(uint n) public pure returns(uint){assembly { n := add(n,1) } unchecked {n++;} return n;}}'
        regions = self.api.detect_opaque_regions(indexed(source, '0.8.28'), 'x.sol')
        self.assertEqual({r['kind'] for r in regions}, {'inline_assembly', 'unchecked'})
        self.assertEqual(len(regions), 2)
        self.assertTrue(all(isinstance(r['ast_id'], int) and r['function_ast_id'] for r in regions))
        self.assertTrue(all(r['basis'] == 'compiler_ast' and r['reasons'] for r in regions))
        self.assertTrue(all('category' not in r for r in regions))

    def test_legacy_assembly_and_utf8_have_exact_region(self):
        source = 'pragma solidity 0.4.26; contract C {function f() public { /* λ */ assembly { let n := 1 } }}'
        for legacy in (False, True):
            regions = self.api.detect_opaque_regions(indexed(source, legacy=legacy), 'x.sol')
            self.assertEqual(len(regions), 1)
            self.assertEqual(source[regions[0]['start']:regions[0]['end']], 'assembly { let n := 1 } }')

    def test_pairing_address_call_is_cryptographic_boundary_but_name_is_not(self):
        source = 'pragma solidity 0.8.28; contract C {function verifyProof(bytes memory proof) public {address(8).staticcall(proof); address(42).staticcall(proof);}}'
        regions = self.api.detect_opaque_regions(indexed(source, '0.8.28'), 'x.sol')
        self.assertEqual(len(regions), 1)
        self.assertEqual(regions[0]['kind'], 'cryptographic_precompile')
        self.assertEqual(source[regions[0]['start']:regions[0]['end']], 'address(8).staticcall(proof)')
        self.assertIn('pairing', ' '.join(regions[0]['reasons']))

    def test_assembly_concrete_pairing_retains_enclosing_solidity_boundary(self):
        source = 'pragma solidity 0.8.28; contract C {function f() public view {assembly {let success := staticcall(gas(), 8, 0, 0, 0, 0)}}}'
        regions = self.api.detect_opaque_regions(indexed(source, '0.8.28'), 'x.sol')
        self.assertEqual(len(regions), 1)
        self.assertEqual(regions[0]['kind'], 'inline_assembly')
        self.assertIn('pairing', ' '.join(regions[0]['reasons']))

    def test_comments_strings_and_verifyproof_name_do_not_imply_opacity(self):
        source = 'pragma solidity 0.8.28; contract ZKP {function verifyProof() public pure returns(string memory){ /* assembly { } unchecked {} */ return "assembly unchecked pairing";}}'
        self.assertEqual(self.api.detect_opaque_regions(indexed(source, '0.8.28'), 'ZKP.sol'), [])
        self.assertEqual(self.api.detect_opaque_regions(build_program_index(source, hashlib.sha256(source.encode()).hexdigest()), 'ZKP.sol'), [])

    def test_masked_fallback_is_located_and_explicitly_lexical(self):
        source = 'contract C {function f() public {assembly { let n := 1 } unchecked {n++;}}}'
        regions = self.api.detect_opaque_regions(build_program_index(source, hashlib.sha256(source.encode()).hexdigest()), 'x.sol')
        self.assertEqual({r['kind'] for r in regions}, {'inline_assembly', 'unchecked'})
        self.assertTrue(all(r['basis'] == 'lexical_fallback' and r['ast_id'] is None and r['function_ast_id'] is None for r in regions))

    def test_real_loop_is_feature_and_assembly_sstore_is_sensitive_sink(self):
        source = 'pragma solidity 0.8.28; contract C {function f(uint n) public {for(uint i=0;i<n;i++){n+=i;} assembly {sstore(0,n)}}}'
        index = indexed(source, '0.8.28')
        regions = self.api.detect_opaque_regions(index, 'x.sol')
        self.assertEqual({r['kind'] for r in regions}, {'inline_assembly', 'complex_loop'})
        from contract_evidence.source.semantic_dependencies import build_semantic_graph
        graph = build_semantic_graph(index, 'x.sol')
        assembly = next(n for n in graph['nodes'].values() if n['kind'] == 'InlineAssembly')
        self.assertEqual(assembly['sink_kind'], 'storage_write')
        self.assertTrue(any(b['sink_id'] == assembly['id'] for b in graph['blind_spots']))

    def test_legacy_concrete_pairing_and_assembly_pairing_are_structural(self):
        source = 'pragma solidity 0.4.26; contract C {function f() public {address(8).call(""); assembly {let success := staticcall(gas, 8, 0, 0, 0, 0)}}}'
        for legacy in (False, True):
            regions = self.api.detect_opaque_regions(indexed(source, legacy=legacy), 'x.sol')
            self.assertEqual(len(regions), 2)
            self.assertTrue(all('pairing' in ' '.join(r['reasons']) for r in regions))

    def test_legacy_pairing_options_require_final_invocation(self):
        source = 'pragma solidity 0.4.26; contract C {function f() public {address(8).call.gas(1000); address(8).call.gas(1000)("");}}'
        for legacy in (False, True):
            regions = self.api.detect_opaque_regions(indexed(source, legacy=legacy), 'x.sol')
            self.assertEqual(len(regions), 1)
            self.assertEqual(source[regions[0]['start']:regions[0]['end']], 'address(8).call.gas(1000)("")')
