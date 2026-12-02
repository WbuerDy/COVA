"""Empirical identity boundary for the installed solc0.4.25; real compiler output."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
import subprocess
import unittest

ROOT = PROJECT_ROOT
from tests.compiler.test_free_blockhash_identity import SOURCE,SHADOW,caller_fragment,projected,free_callee
from tests.evidence.model.test_evidence_packet import record
from contract_evidence.source.source_index import _ast_walk,_attrs,_node_kind


def compile025(source, *, legacy=True, imported=False):
    filename='PRIVATE_FILE_CANARY.sol'
    kind='legacyAST' if legacy else 'ast'
    sources={filename:{'content':source}}
    if imported:sources['Other.sol']={'content':'pragma solidity ^0.4.24;contract Other{}'}
    standard=dict(language='Solidity',sources=sources,settings={'outputSelection':{'*':{'':[kind]}}})
    run=subprocess.run([str(ROOT/'.local-runtime/solcx/solc-v0.4.25'),'--standard-json'],input=json.dumps(standard),
        text=True,capture_output=True,check=True,timeout=10)
    output=json.loads(run.stdout)
    errors=[e for e in output.get('errors',[]) if e.get('severity')=='error']
    if errors:raise AssertionError(errors)
    item=record(source,[('SWC-120','blockhash(1)')],compiler_ast={'ast':output['sources'][filename][kind]})
    item['compiler_ast']['provenance']['compiler']={'version':'0.4.25'}
    return item


class Actual0425HashIdentityTests(unittest.TestCase):
    def test_actual_native_identity_fullunit_and_fragment(self):
        for legacy in (False,True):
            with self.subTest(legacy=legacy):
                item=compile025(SOURCE%'',legacy=legacy)
                root=item['compiler_ast']['ast'];callee=free_callee(item)
                self.assertGreater(_attrs(callee)['referencedDeclaration'],max(n['id'] for n,_ in _ast_walk(root)))
                self.assertTrue(projected(item)[1])
                self.assertEqual(bool(projected(caller_fragment(item))[1]),not legacy)

    def test_actual_same_signature_user_view_fullunit_and_fragment(self):
        for legacy in (False,True):
            item=compile025(SOURCE%SHADOW,legacy=legacy)
            root=item['compiler_ast']['ast'];callee=free_callee(item)
            self.assertLess(_attrs(callee)['referencedDeclaration'],root['id'])
            self.assertEqual(projected(item)[1],[])
            self.assertEqual(projected(caller_fragment(item))[1],[])

    def test_actual_local_pointer_shadow_even_when_declaration_omitted(self):
        source=(SOURCE%'function helper(uint h)internal view returns(bytes32){return bytes32(h);}')
        source=source.replace('uint draw=','function(uint)internal view returns(bytes32) blockhash=helper;uint draw=')
        item=compile025(source)
        self.assertEqual(projected(item)[1],[])
        self.assertEqual(projected(caller_fragment(copy.deepcopy(item)))[1],[])
        function=next(n for n,_ in _ast_walk(item['compiler_ast']['ast']) if _node_kind(n)=='FunctionDefinition' and _attrs(n).get('name')=='f')
        body=next(n for n in function['children'] if _node_kind(n)=='Block')
        body['children']=body['children'][1:]
        self.assertEqual(projected(item)[1],[])

    def test_actual_import_and_omitted_import_remain_unknown(self):
        source=(SOURCE%'').replace('contract C{','import "Other.sol";contract C{')
        item=compile025(source,imported=True)
        self.assertEqual(projected(item)[1],[])
        item['compiler_ast']['ast']['children']=[n for n in item['compiler_ast']['ast']['children'] if _node_kind(n)!='ImportDirective']
        self.assertEqual(projected(item)[1],[])

    def test_actual_omitted_user_function_and_inheritance_remain_unknown(self):
        item=compile025(SOURCE%SHADOW)
        contract=next(n for n,_ in _ast_walk(item['compiler_ast']['ast']) if _node_kind(n)=='ContractDefinition')
        contract['children']=[n for n in contract['children'] if not (_node_kind(n)=='FunctionDefinition' and _attrs(n).get('name')=='blockhash')]
        self.assertEqual(projected(item)[1],[])
        item=compile025((SOURCE%'').replace('contract C{','contract Base{}contract C is Base{'))
        self.assertEqual(projected(item)[1],[])


if __name__ == '__main__':
    unittest.main()
