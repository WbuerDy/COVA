import copy
from pathlib import Path
import tempfile
import unittest

from contract_evidence.collection.no_effect_declaration_review import collect_unused_witnesses, compiler_intent_sites
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.support.paths import PROJECT_ROOT


SRC = """pragma solidity 0.8.12;
contract Sample {
    uint private reserved;
    uint private constant discard = 2;
    uint private constant used = 3;
    function hidden() private pure returns (uint) { return 1; }
    function active() private pure returns (uint) { return used; }
    function publicAPI() public pure returns (uint) { return active(); }
    function pointer() public pure returns (uint) {
        function() internal pure returns (uint) fn = callable;
        return fn();
    }
    function callable() private pure returns (uint) { return 3; }
    function adapter() internal view returns (bytes calldata) {
        this;
        return msg.data;
    }
    function balance() public view returns (uint) {
        this;
        return address(this).balance;
    }
    function intendedHook() internal pure virtual returns (uint) { return 0; }
}
"""


def compiled(source):
    binaries = PROJECT_ROOT/'.local-runtime/solcx'
    binary = binaries/'solc-v0.8.12'
    if not binary.exists():
        raise unittest.SkipTest('pinned solc 0.8.12 unavailable')
    with tempfile.TemporaryDirectory() as tmp:
        raw = prepare_record(dict(filename='T.sol',source=source),binaries,Path(tmp)/'compile',compiler=binary)
    if raw['compiler_ast']['status']!='ok':
        raise AssertionError(raw['compiler_ast']['diagnostics'])
    return raw


class NoEffectDeclarationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=compiled(SRC)

    def test_private_unreferenced_proofs_exclude_api_layout_hooks_and_pointer_targets(self):
        witnesses=collect_unused_witnesses(self.raw,['SWC-135'])
        self.assertEqual({w['line'] for w in witnesses},{4,6})
        for w in witnesses:
            self.assertEqual((w['file'],w['quote']),('T.sol',SRC.splitlines()[w['line']-1]))
            self.assertTrue(w['source_byte_range']['length']>0 and w['compilation_id'])
        self.assertFalse(collect_unused_witnesses(self.raw,['SWC-108']))

    def test_receiver_only_counterfactual_preserves_position_and_excludes_other_state_reads(self):
        w,=compiler_intent_sites(self.raw,['SWC-135'])
        self.assertEqual(w['line'],15)
        self.assertEqual(w['basis'],'solc:counterfactual_pure_warning')
        self.assertEqual(w['source_byte_range'],dict(start=SRC.encode().index(b'this;'),length=4))

    def test_assembly_and_bad_artifacts_fail_closed(self):
        source=SRC.replace('return active();','assembly { pop(0) } return active();')
        self.assertFalse(collect_unused_witnesses(compiled(source),['SWC-135']))
        raw=copy.deepcopy(self.raw)
        raw['compiler_ast']['diagnostics'].append({'severity':'warning'})
        self.assertEqual(compiler_intent_sites(raw,['SWC-135']),[])
        self.assertEqual(collect_unused_witnesses(raw,['SWC-135']),[])

    def test_build_equivalence_for_unreferenced_non_abi_members_in_concrete_leaf(self):
        raw=compiled("""pragma solidity 0.8.12;
contract Leaf {
    struct Spare { uint val; }
    function extra(uint x) internal pure returns(uint) { return x; }
    function publicAPI(uint x) public pure returns(uint) { return x; }
}
library Reusable {
    function externallyImported(uint x) internal pure returns(uint) { return x; }
}
""")
        found=collect_unused_witnesses(raw,['SWC-135'])
        self.assertEqual({w['line'] for w in found},{3,4})
        self.assertTrue(all(w.get('unchanged_build_sha256') for w in found))

    def test_unrelated_assembly_requires_equivalence_for_isolated_private_declaration(self):
        raw=compiled(SRC+'\ncontract Data { function f() public pure { assembly { pop(0) } } }')
        found=collect_unused_witnesses(raw,['SWC-135'])
        self.assertEqual({w['line'] for w in found},{4,6})
        self.assertTrue(all(w.get('unchanged_build_sha256') for w in found))
