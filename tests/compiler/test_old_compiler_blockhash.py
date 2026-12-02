"""Solc0.4.9 omits member reference fields, but retains magic block identity."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from contract_evidence.compiler.compiler_builtins import hash_builtin_role
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from tests.collection.test_candidate_discovery import LABELS
from tests.evidence.model.test_evidence_packet import record

ROOT = PROJECT_ROOT


def compiled(body):
    source = 'pragma solidity ^0.4.0;' + body
    compiler = ROOT / '.venv-elsa/.solc-select/artifacts/solc-0.4.9/solc-0.4.9'
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, 'case.sol').write_text(source)
        result = subprocess.run([str(compiler), '--combined-json', 'ast', 'case.sol'],
            cwd=folder, capture_output=True, text=True, check=True, timeout=10)
    ast = json.loads(result.stdout)['sources']['case.sol']['AST']
    item = record(source, [('SWC-120', 'block.blockhash(')], compiler_ast={'ast': ast})
    item['compiler_ast']['provenance']['compiler'] = {'version': '0.4.9'}
    return item


def member(node):
    if isinstance(node, dict):
        if node.get('name') == 'MemberAccess' and node.get('attributes', {}).get('member_name') == 'blockhash':
            return node
        for value in node.values():
            result = member(value)
            if result is not None:
                return result
    elif isinstance(node, list):
        for value in node:
            result = member(value)
            if result is not None:
                return result
    return None


class OldCompilerBlockhashTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.item = compiled('contract C{function f(uint h) constant returns(bytes32){return block.blockhash(h);}}')
        cls.callee = member(cls.item['compiler_ast'])
        cls.index = {'compiler_ast': cls.item['compiler_ast']}

    def test_real_old_ast_projects_native_identity_without_member_reference(self):
        self.assertNotIn('referencedDeclaration', self.callee['attributes'])
        self.assertEqual(hash_builtin_role(self.callee, index=self.index), 'blockhash')
        packet = prepare_evidence(self.item, LABELS)['packet']
        calls = [f['expression'] for f in packet['evidence'] if f.get('operation') == 'call']
        self.assertTrue(any(call.get('callee') == {'kind': 'builtin', 'role': 'blockhash'} for call in calls))

    def test_user_contract_named_block_does_not_inherit_magic_identity(self):
        item = compiled('contract B{function blockhash(uint n) returns(bytes32){return bytes32(n);}}'
            'contract C{function f(B block,uint h) returns(bytes32){return block.blockhash(h);}}')
        callee = member(item['compiler_ast'])
        self.assertIsNone(hash_builtin_role(callee, index={'compiler_ast': item['compiler_ast']}))
        packet = prepare_evidence(item, LABELS)['packet']
        self.assertFalse(any(f.get('expression', {}).get('callee') == {'kind': 'builtin', 'role': 'blockhash'}
                             for f in packet['evidence']))

    def test_missing_reference_requires_known_old_compiler_schema(self):
        self.assertIsNone(hash_builtin_role(self.callee))
        self.assertIsNone(hash_builtin_role(self.callee, index={'compiler_ast': None}))
        for version in (None, '0.4.26', '0.8.0'):
            index = {'compiler_ast': {'provenance': {'compiler': {'version': version}}}}
            self.assertIsNone(hash_builtin_role(self.callee, index=index))

    def test_conflicting_reference_type_or_target_stays_unresolved(self):
        for change in ('reference', 'base_type', 'signature'):
            callee = copy.deepcopy(self.callee)
            if change == 'reference':
                callee['attributes']['referencedDeclaration'] = 42
            elif change == 'base_type':
                callee['children'][0]['attributes']['type'] = 'contract B'
            else:
                callee['attributes']['type'] = 'function (uint256) returns (uint256)'
            self.assertIsNone(hash_builtin_role(callee, index=self.index))
        self.assertIsNone(hash_builtin_role(self.callee, {'name': 'FunctionDefinition'}, index=self.index))


if __name__ == '__main__':
    unittest.main()
