"""Compiler-bound type and hash identities must survive evidence projection."""
from tests.support.paths import PROJECT_ROOT
import json
import subprocess
import unittest

from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.evidence.protocol.evidence_reasoning import _unknown_expression
from tests.evidence.model.test_evidence_packet import record, LABELS


ROOT = PROJECT_ROOT


def compiler_packet(body, *, legacy=False, call_fragment=False):
    source = 'pragma solidity ^0.4.24;' + body
    filename = 'PRIVATE_FILE_CANARY.sol'
    format_name = 'legacyAST' if legacy else 'ast'
    standard = dict(language='Solidity', sources={filename: {'content': source}},
        settings={'outputSelection': {'*': {'': [format_name]}}})
    run = subprocess.run([str(ROOT / '.local-runtime/solcx/solc-v0.4.26'), '--standard-json'],
        input=json.dumps(standard), text=True, capture_output=True, check=True, timeout=10)
    output = json.loads(run.stdout)
    errors = [e for e in output.get('errors', []) if e.get('severity') == 'error']
    if errors:
        raise AssertionError(errors)
    ast = output['sources'][filename][format_name]
    if call_fragment:
        def calls(node):
            if isinstance(node, dict):
                kind = node.get('nodeType', node.get('name'))
                callee = node.get('expression', (node.get('children') or [{}])[0])
                attrs = callee.get('attributes', callee)
                if kind == 'FunctionCall' and attrs.get('memberName', attrs.get('member_name')) == 'call':
                    yield node
                for child in node.values():
                    yield from calls(child)
            elif isinstance(node, list):
                for child in node:
                    yield from calls(child)
        ast = next(calls(ast))
    item = record(source, [('SWC-104', 'a.call(')], compiler_ast={'ast': ast})
    packet = prepare_evidence(item, LABELS)['packet']
    validate_packet(packet)
    return packet


def reported_call(packet):
    return next(f for f in packet['evidence'] if f.get('operation') == 'external_call')


class BuiltinExpressionProjectionTests(unittest.TestCase):
    def test_fixed_bytes_cast_retains_width_without_unknown_expression_gap(self):
        for legacy in (False, True):
            for size in (1, 4, 32):
                with self.subTest(legacy=legacy, size=size):
                    p = compiler_packet('contract C{function f(address a)public{'
                        f'a.call(bytes{size}(keccak256("go()")));' + '}}', legacy=legacy)
                    cast = reported_call(p)['expression']['arguments'][0]
                    self.assertEqual(cast['kind'], 'type_conversion')
                    self.assertEqual(cast['callee'], {'kind': 'builtin', 'role': 'bytes', 'bits': size * 8})
                    self.assertFalse(_unknown_expression(cast))
                    self.assertFalse(any(f.get('missing_kind') == 'expression_structure_unknown'
                                         for f in p['evidence']))

    def test_sha3_needs_builtin_identity_beyond_its_return_signature(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                p = compiler_packet('contract C{function f(address a)public{a.call(sha3("go()"));}}',
                                    legacy=legacy)
                hashed = reported_call(p)['expression']['arguments'][0]
                if legacy:
                    # Legacy AST has only a positive declaration ID and a type
                    # string shared by user functions; retain uncertainty.
                    self.assertEqual(hashed['callee']['kind'], 'symbol')
                else:
                    self.assertEqual(hashed['callee'], {'kind': 'builtin', 'role': 'keccak256'})

    def test_missing_no_arg_user_sha3_declaration_is_not_hash_builtin(self):
        body = ('contract C{function sha3()internal pure returns(bytes32){return bytes32(0);}'
                'function f(address a)public{a.call(sha3());}}')
        for legacy in (False, True):
            for call_fragment in (False, True):
                with self.subTest(legacy=legacy, call_fragment=call_fragment):
                    p = compiler_packet(body, legacy=legacy, call_fragment=call_fragment)
                    hashed = reported_call(p)['expression']['arguments'][0]
                    self.assertEqual(hashed['callee']['kind'], 'symbol')

    def test_user_defined_sha3_retains_its_real_function_binding(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                p = compiler_packet('contract C{function sha3(uint x)internal pure returns(uint){return x;}'
                                    'function f(address a)public{a.call(sha3(1));}}', legacy=legacy)
                hashed = reported_call(p)['expression']['arguments'][0]
                self.assertEqual(hashed['callee']['kind'], 'symbol')
                relation = next(f for f in p['evidence'] if f.get('kind') == 'call_relation'
                                and f.get('target_function_ids'))
                self.assertEqual(relation['resolution'], 'resolved')
                self.assertEqual(len(relation['target_function_ids']), 1)

    def test_without_compiler_ast_sha3_is_not_promoted_to_a_builtin(self):
        source = 'contract C{function f(address a)public{a.call(sha3("go()"));}}'
        p = prepare_evidence(record(source, [('SWC-104', 'a.call(')]), LABELS)['packet']
        hashed = reported_call(p)['expression']['arguments'][0]
        self.assertEqual(hashed['callee']['kind'], 'symbol')


if __name__ == '__main__':
    unittest.main()
