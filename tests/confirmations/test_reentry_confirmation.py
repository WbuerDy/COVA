"""Real compiler counterexamples for native reentry protection certificates."""
from tests.support.paths import PROJECT_ROOT
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT=PROJECT_ROOT
CALL='msg.sender.call.value(a)("")'
LOCK='modifier gate(){require(!locked);locked=true;_;locked=false;}'


class ReentryConfirmationTests(unittest.TestCase):
    def analyze(self, source, **kwargs):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.confirmations.reentry_confirmation'))
        from contract_evidence.confirmations.reentry_confirmation import analyze_source
        result=analyze_source('pragma solidity 0.4.26;'+source,python=ROOT/'.venv-elsa/bin/python',
                             solc=ROOT/'.local-runtime/solcx/solc-v0.4.26',**kwargs)
        self.assertEqual(result['status'],'ok',result)
        return result

    def check(self, source, **kwargs):
        rows=self.analyze(source,**kwargs)['calls']
        self.assertTrue(rows)
        return rows[0]['status']=='protected'

    def bank(self, body, extra='', parameters='uint a', bits=256):
        return 'contract C{mapping(address=>uint%d) m;function f(%s) public payable{%s}%s}'%(bits,parameters,body,extra)

    def test_lock_checks_actual_storage_and_all_other_entries(self):
        safe='contract C{bool locked;bool other;mapping(address=>uint) m;'+LOCK+'function f(uint a) public gate{'+CALL+';m[msg.sender]=0;}%s}'
        self.assertTrue(self.check(safe%''))
        for source in [safe%('function reset() public{locked=false;}'),
                       safe%('function g() public{m[msg.sender]=1;}'),
                       (safe%'').replace('locked=true','other=true'),
                       (safe%'').replace(' public gate',' public'),
                       (safe%'').replace(CALL,'locked=false;'+CALL),
                       (safe%'').replace('_;locked=false;','locked=false;_;')]:
            with self.subTest(source=source): self.assertFalse(self.check(source))

    def test_prepaid_withdrawal_and_zeroing_are_protected(self):
        bodies=['require(m[msg.sender]>=a);m[msg.sender]-=a;'+CALL+';',
                'if(m[msg.sender]>=a){m[msg.sender]-=a;'+CALL+';}',
                'uint old=m[msg.sender];m[msg.sender]=0;msg.sender.call.value(old)("");']
        for body in bodies:
            with self.subTest(body=body):self.assertTrue(self.check(self.bank(body)))

    def test_late_conditional_wrong_key_and_underpaid_debits_are_not_proofs(self):
        bodies=[CALL+';m[msg.sender]-=a;',
                'require(m[msg.sender]>=a);if(a==0){m[msg.sender]-=a;}'+CALL+';',
                'require(m[msg.sender]>=a);m[address(1)]-=a;'+CALL+';',
                'require(m[msg.sender]>=a);m[msg.sender]-=a;msg.sender.call.value(a+1)("");',
                'm[msg.sender]-=a;'+CALL+';',
                'require(m[msg.sender]>=a);m[msg.sender]-=a;'+CALL+';m[msg.sender]+=a;',
                'require(m[msg.sender]>=a);m[msg.sender]-=a;'+CALL+';'+CALL+';']
        for body in bodies:
            with self.subTest(body=body):self.assertFalse(self.check(self.bank(body)))

    def test_every_writer_and_payout_must_preserve_accounting(self):
        body='require(m[msg.sender]>=a);m[msg.sender]-=a;'+CALL+';'
        for extra,expected in [
            ('function deposit() public payable{m[msg.sender]+=msg.value;}',True),
            ('function deposit() public payable{m[msg.sender]+=msg.value;m[msg.sender]+=msg.value;}',False),
            ('function grant(uint x) public{m[msg.sender]=x;}',False),
            ('function other(uint x) public{msg.sender.call.value(x)("");}',False),
            ('function reset() public{m[msg.sender]=0;}',True)]:
            with self.subTest(extra=extra):self.assertEqual(self.check(self.bank(body,extra)),expected)

    def test_simple_wrapper_preserves_value_once_but_repeated_internal_calls_do_not(self):
        body='require(m[msg.sender]>=a);m[msg.sender]-=a;'+CALL+';'
        deposit='function deposit() public payable{m[msg.sender]+=msg.value;}'
        self.assertTrue(self.check(self.bank(body,deposit+'function() public payable{deposit();}')))
        self.assertFalse(self.check(self.bank(body,deposit+'function() public payable{deposit();deposit();}')))

    def test_unknown_effects_short_circuit_dispatch_and_budgets_have_no_authority(self):
        body='require(m[msg.sender]>=a);m[msg.sender]-=a;'+CALL+';'
        for prefix in ['assembly {mstore(0,0)}','while(a>0){a--;}',
                       'bool b=a==0 || ((a=0)==0);', 'address(1).delegatecall("");']:
            with self.subTest(prefix=prefix):self.assertFalse(self.check(self.bank(prefix+body)))
        self.assertFalse(self.check(self.bank(body),max_steps=0))
        self.assertFalse(self.check(self.bank(body),solver_timeout_ms=0))

    def test_actual_uint_width_and_cached_state_cannot_hide_excess_payout(self):
        # Widened outgoing amount must not borrow the wrapping uint8 result.
        self.assertFalse(self.check(self.bank('require(m[msg.sender]>=a);m[msg.sender]-=a;msg.sender.call.value(uint(a)+256)("");',parameters='uint8 a',bits=8)))
        self.assertFalse(self.check(self.bank('uint old=m[msg.sender];m[msg.sender]=0;'+CALL+';m[msg.sender]=old;')))

    def test_modifier_only_bypass_and_uninitialized_storage_alias_cannot_be_ignored(self):
        locked='contract C{bool locked;mapping(address=>uint) m;'+LOCK+'function f(uint a) public gate{'+CALL+';m[msg.sender]=0;}modifier bypass(){locked=false;_;}function reset() public bypass{}}'
        body='require(m[msg.sender]>=a);m[msg.sender]-=a;'+CALL+';'
        corrupt='struct S{mapping(address=>uint) v;}function corrupt() public{S storage s;s.v[msg.sender]=99;}'
        for source in (locked,self.bank(body,corrupt)):
            with self.subTest(source=source):self.assertFalse(self.check(source))

    def test_real_safe_withdrawal_and_vulnerable_original(self):
        records=json.loads((ROOT/'tests/fixtures/reentry_source_controls.json').read_text())
        source=next(r['source'] for r in records if r['id']=='safe_reentry')
        # The source already has a compatible pragma; analyze accepts multiples.
        self.assertTrue(self.check(source))
        unsafe=source.replace('balances[msg.sender]-=_am;','').replace('Log.AddMessage(msg.sender,_am,"Collect");','balances[msg.sender]-=_am;Log.AddMessage(msg.sender,_am,"Collect");')
        self.assertFalse(self.check(unsafe))

    def test_contract_creation_value_and_constructor_callback_are_not_ignored(self):
        source='contract D{constructor(address to) public payable{to.call.value(msg.value)("");}}'
        body='require(m[msg.sender]>=a);m[msg.sender]-=a;'+CALL+';'
        source+=self.bank(body,'function g() public{(new D).value(m[msg.sender])(msg.sender);}')
        artifact=self.analyze(source)
        full='pragma solidity 0.4.26;'+source
        row=next(r for r in artifact['calls'] if r['start']==full.index(CALL))
        self.assertNotEqual(row['status'],'protected')

    def test_array_length_underflow_cannot_hide_arbitrary_storage_writes(self):
        body='require(m[msg.sender]>=a);m[msg.sender]-=a;'+CALL+';'
        extra='uint[] values;function corrupt(uint i,uint v) public{values.length--;values[i]=v;}'
        self.assertFalse(self.check(self.bank(body,extra)))

    def test_mutex_does_not_cover_an_unlocked_public_getter(self):
        source='contract C{bool locked;uint public total;'+LOCK+'function f(uint a) public gate{'+CALL+';total-=1;}}'
        self.assertFalse(self.check(source))

    def test_cli_preserves_record_and_does_not_overwrite(self):
        script=ROOT/'scripts/analysis/prepare_reentry_confirmation.py'
        self.assertTrue(script.exists())
        with tempfile.TemporaryDirectory() as directory:
            source='pragma solidity 0.4.26;'+self.bank('require(m[msg.sender]>=a);m[msg.sender]-=a;'+CALL+';')
            original=dict(id='local',source=source,evidence=[])
            inp=Path(directory)/'input.json';out=Path(directory)/'output.json';inp.write_text(json.dumps(original))
            cmd=[sys.executable,str(script),str(inp),str(out),'--solc',str(ROOT/'.local-runtime/solcx/solc-v0.4.26')]
            first=subprocess.run(cmd,capture_output=True,text=True)
            self.assertEqual(first.returncode,0,first.stderr)
            record=json.loads(out.read_text());artifact=record.pop('reentry_confirmation')
            self.assertEqual(record,original);self.assertEqual(artifact['status'],'ok')
            self.assertEqual(json.loads(first.stdout)['model_calls'],0)
            before=out.read_bytes();again=subprocess.run(cmd,capture_output=True,text=True)
            self.assertNotEqual(again.returncode,0);self.assertEqual(out.read_bytes(),before)


if __name__=='__main__':unittest.main()
