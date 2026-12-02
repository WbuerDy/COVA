"""Unsigned range proofs must follow actual compiler paths and mutable values."""
from tests.support.paths import PROJECT_ROOT
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = PROJECT_ROOT


class ArithmeticConfirmationTests(unittest.TestCase):
    def analyze(self, source, **kwargs):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.confirmations.arithmetic_confirmation'),
                             'Arithmetic confirmation adapter must exist')
        from contract_evidence.confirmations.arithmetic_confirmation import analyze_source
        result = analyze_source('pragma solidity 0.4.26;' + source,
            python=ROOT / '.venv-elsa/bin/python', solc=ROOT / '.local-runtime/solcx/solc-v0.4.26', **kwargs)
        self.assertEqual(result['status'], 'ok', result)
        return result

    def operation(self, body, *, params='uint x,uint y,bool b', state='', quote='x-y', **kwargs):
        text = 'contract C {' + state + 'function f(' + params + ') public returns(uint){' + body + '}}'
        result = self.analyze(text, **kwargs)
        full = 'pragma solidity 0.4.26;' + text
        matches = [r for r in result['findings'] if r['start'] == full.index(quote) and r['length'] == len(quote)]
        self.assertEqual(len(matches), 1, result)
        return matches[0]['status']

    def test_safe_unsigned_preconditions_cover_zero_and_bounds(self):
        for body, quote in [('require(x>=y);return x-y;', 'x-y'),
                            ('require(x<100 && y<100);return x+y;', 'x+y'),
                            ('if(x<y){revert();}return x-y;', 'x-y'),
                            ('if(b){require(x>=y);}else{require(y==0);}return x-y;', 'x-y')]:
            with self.subTest(body=body):
                self.assertEqual(self.operation(body, quote=quote), 'all_values_in_range')

    def test_missing_optional_wrong_and_overwritten_guards_do_not_prove_safety(self):
        for body, quote in [('return x-y;', 'x-y'), ('if(b){require(x>=y);}return x-y;', 'x-y'),
                            ('require(x>=y);x=0;return x-y;', 'x-y'),
                            ('require(x<y);return x-y;', 'x-y'), ('return x+y;', 'x+y'),
                            ('require(x+y>=x);return x+y;', 'x+y')]:
            with self.subTest(body=body):
                # The last expression also contains an earlier arithmetic
                # operation; a later check cannot retroactively prove it safe.
                self.assertNotEqual(self.operation(body, quote=quote), 'all_values_in_range')

    def test_mapping_identity_and_aliasing_writes(self):
        state='mapping(uint=>uint) m;'
        for body, expected in [
            ('require(m[k]>=v);return m[k]-v;', 'all_values_in_range'),
            ('require(m[j]>=v);return m[k]-v;', 'not_proven'),
            ('require(m[k]>=v);m[j]=0;return m[k]-v;', 'not_proven'),
            ('require(m[k]>=v);k=j;return m[k]-v;', 'not_proven'),
            ('require(m[k]>=v);require(j!=k);m[j]=0;return m[k]-v;', 'all_values_in_range')]:
            with self.subTest(body=body):
                # Match the final arithmetic, not the guard's element read.
                self.assertEqual(self.operation(body, params='uint k,uint j,uint v', state=state,
                                                quote='m[k]-v'), expected)

    def test_width_is_actual_uint8_not_implicitly_uint256(self):
        for bound, expected in [(100, 'all_values_in_range'), (200, 'not_proven')]:
            text='contract C {function f(uint8 x,uint8 y) public returns(uint8){require(x<%d && y<%d);return x+y;}}' % (bound,bound)
            result=self.analyze(text)
            row=next(r for r in result['findings'] if r['kind']=='operation')
            self.assertEqual((row['bits'],row['status']),(8,expected))

    def test_state_initializers_are_not_entry_invariants(self):
        self.assertEqual(self.operation('return balance+x;',state='uint balance=0;',quote='balance+x'), 'not_proven')
        self.assertEqual(self.operation('require(balance<100 && x<100);return balance+x;',state='uint balance;',quote='balance+x'), 'all_values_in_range')

    def test_real_library_target_summary_does_not_trust_names(self):
        for guard, expected in [('require(x>=y);','all_values_in_range'),('','not_proven')]:
            text='library SafeMath {function sub(uint x,uint y) internal returns(uint){'+guard+'return x-y;}}contract C {function f(uint a,uint b) public returns(uint){return SafeMath.sub(a,b);}}'
            row=next(r for r in self.analyze(text)['findings'] if r['kind']=='call')
            self.assertEqual(row['status'],expected)
            self.assertTrue(row['target'])

    def test_callee_proof_cannot_cover_overflow_in_call_argument_expression(self):
        text='library L {function sub(uint x,uint y) internal returns(uint){require(x>=y);return x-y;}}contract C {function f(uint a,uint b) public returns(uint){return L.sub(a+b,b);}}'
        call=next(r for r in self.analyze(text)['findings'] if r['kind']=='call')
        self.assertNotEqual(call['status'],'all_values_in_range')

    def test_unknown_effects_and_budgets_never_become_proofs(self):
        for body in ['while(b){x=x;}require(x>=y);return x-y;',
                     'assembly { mstore(0, 0) } require(x>=y);return x-y;',
                     'address(0).call("");require(x>=y);return x-y;']:
            with self.subTest(body=body):
                self.assertEqual(self.operation(body), 'unknown')
        self.assertEqual(self.operation('require(x>=y);return x-y;',max_steps=0),'unknown')
        self.assertEqual(self.operation('require(x>=y);return x-y;',solver_timeout_ms=0),'unknown')

    def test_modifiers_signed_arithmetic_and_recursive_helpers_are_unknown(self):
        sources=[
            'contract C {modifier g(){_;}function f(uint x,uint y) public g returns(uint){require(x>=y);return x-y;}}',
            'contract C {function f(int x,int y) public returns(int){require(x>=y);return x-y;}}',
            'contract C {function h(uint x,uint y) internal returns(uint){return h(x,y)+x;}function f(uint x,uint y) public returns(uint){return h(x,y);}}']
        for text in sources:
            with self.subTest(text=text):
                rows=self.analyze(text)['findings']
                self.assertTrue(rows)
                self.assertTrue(all(r['status']=='unknown' for r in rows))

    def test_unreachable_arithmetic_is_not_reported_as_a_reached_range_proof(self):
        self.assertEqual(self.operation('require(false);return x-y;'), 'unknown')

    def test_short_circuit_side_effects_cannot_create_unconditional_value_facts(self):
        for expression in ['b && ((x=0)==0)', 'b || ((x=0)==0)',
                           'b && ((m[y]=0)==0)', 'b || ((m[y]=0)==0)']:
            quote = 'm[y]+1' if 'm[y]' in expression else 'x+1'
            with self.subTest(expression=expression):
                self.assertEqual(self.operation('bool ok='+expression+';return '+quote+';',
                    state='mapping(uint=>uint) m;', quote=quote), 'unknown')

    def test_cli_preserves_input_and_refuses_to_overwrite_an_artifact(self):
        script=ROOT/'scripts/analysis/prepare_arithmetic_confirmation.py'
        self.assertTrue(script.exists(),'Local preparation command must exist')
        with tempfile.TemporaryDirectory() as directory:
            source='pragma solidity 0.4.26;contract C{function f(uint x,uint y) public returns(uint){require(x>=y);return x-y;}}'
            original=dict(id='local',source=source,evidence=[])
            inp=Path(directory)/'input.json';out=Path(directory)/'enriched.json'
            inp.write_text(json.dumps(original))
            command=[sys.executable,str(script),str(inp),str(out),'--solc',str(ROOT/'.local-runtime/solcx/solc-v0.4.26')]
            result=subprocess.run(command,capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            enriched=json.loads(out.read_text());self.assertEqual(enriched.pop('arithmetic_confirmation')['status'],'ok')
            self.assertEqual(enriched,original);self.assertEqual(json.loads(inp.read_text()),original)
            self.assertEqual(json.loads(result.stdout)['model_calls'],0)
            content=out.read_bytes();again=subprocess.run(command,capture_output=True,text=True)
            self.assertNotEqual(again.returncode,0);self.assertEqual(out.read_bytes(),content)


if __name__ == '__main__':
    unittest.main()
