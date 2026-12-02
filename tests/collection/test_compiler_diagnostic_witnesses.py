import copy
import tempfile
import unittest
from pathlib import Path

from contract_evidence.collection.compiler_diagnostic_witnesses import collect_compiler_witnesses
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.support.paths import PROJECT_ROOT


SOURCE = """pragma solidity 0.4.26;
import "./Base.sol";
contract Example is Base {
    // Multibyte text before source locations: 演示
    uint /* internal */ implicitState;
    uint internal explicitState;
    uint internal shared;
    string internal example = "throw";
    function check(uint n) public {
        n == 5;
        n += 1;
        require(n > 1);
        if (n > 2) throw;
    }
    function oldStyle(uint n) returns (uint) { return n; }
    function() payable {}
    function Example() {}
    function local(uint shared) public pure returns (uint) { return shared; }
    mapping(address => uint) private amounts;
    function discard(uint n) public { amounts[msg.sender] == n; }
    function marker() public pure returns (uint) { return 0; }
    function neutral(uint marker) public pure returns (uint) { return marker; }
    function() external callback;
    function() internal internal explicitCallback;
    function() returns (uint) internal callbackWithReturn;
}
"""
BASE = """pragma solidity 0.4.26;
contract Base {
    uint internal shared;
    uint independent;
}
"""
ALLOWED = {'SWC-100', 'SWC-108', 'SWC-111', 'SWC-119', 'SWC-135'}


class CompilerDiagnosticWitnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        binaries = PROJECT_ROOT / '.local-runtime/solcx'
        compiler = binaries / 'solc-v0.4.26'
        if not compiler.exists():
            raise unittest.SkipTest('pinned solc 0.4.26 unavailable')
        with tempfile.TemporaryDirectory() as tmp:
            cls.raw = prepare_record(dict(source=SOURCE, filename='Example.sol',
                dependencies={'Base.sol': BASE}), binaries, Path(tmp) / 'compile', compiler=compiler)
        if cls.raw['compiler_ast']['status'] != 'ok':
            raise AssertionError(cls.raw['compiler_ast']['diagnostics'])

    def test_scoped_semantic_witnesses_bind_exact_lines_and_files(self):
        witnesses = collect_compiler_witnesses(self.raw, ALLOWED)
        by_category = {c: {(w['file'], w['line']) for w in witnesses if w['category'] == c}
                       for c in ALLOWED}
        self.assertEqual(by_category, {
            'SWC-100': {('Example.sol', 15)},
            'SWC-108': {('Example.sol', 5), ('Base.sol', 4), ('Example.sol', 23)},
            'SWC-111': {('Example.sol', 13)},
            'SWC-119': {('Example.sol', 7), ('Example.sol', 18)},
            'SWC-135': {('Example.sol', 10), ('Example.sol', 20)},
        })
        for w in witnesses:
            source = SOURCE if w['file'] == 'Example.sol' else BASE
            self.assertEqual(w['quote'], source.splitlines()[w['line'] - 1])
            self.assertTrue(w['basis'] and w['observation'])

    def test_allowed_vocabulary_and_compiler_snapshot_are_required(self):
        self.assertEqual({w['category'] for w in collect_compiler_witnesses(self.raw, ['SWC-135'])},
                         {'SWC-135'})
        stale = copy.deepcopy(self.raw)
        stale['dependencies']['Base.sol'] += '// changed'
        self.assertEqual(collect_compiler_witnesses(stale, ALLOWED), [])
        changed = copy.deepcopy(self.raw)
        changed['compiler_ast']['diagnostics'].append({'severity': 'warning'})
        self.assertEqual(collect_compiler_witnesses(changed, ALLOWED), [])
        no_ast = {k: v for k, v in self.raw.items() if k != 'compiler_ast'}
        self.assertEqual(collect_compiler_witnesses(no_ast, ALLOWED), [])
