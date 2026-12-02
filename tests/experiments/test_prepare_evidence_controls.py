"""Control preparation preserves benchmark material and binds added artifacts."""
from tests.support.paths import PROJECT_ROOT
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from contract_evidence.compiler.compiler_ast import seal
from scripts.analysis.prepare_compiler_ast import prepare_record

ROOT = PROJECT_ROOT


class PreparedControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.directory = Path(cls.temp.name)
        cls.compilers = ROOT / '.local-runtime/solcx'
        if not (cls.compilers / 'solc-v0.8.33').is_file():
            raise unittest.SkipTest('Local solc0.8.33 unavailable')
        cls.originals = [dict(id='checked', filename='C.sol', truth='no_target',
            source='pragma solidity ^0.8.20; contract C { function f(address a) external { (bool ok,)=a.call(""); require(ok); } }',
            evidence=[dict(id='r1',category='SWC-104',description='Unchanged report')],
            tool_runs=[dict(tool='synthetic',status='ok')]),
            dict(id='missing_guard', filename='C.sol', truth=None,
                 source='pragma solidity ^0.8.20; import "./Missing.sol"; contract C {}',
                 evidence=[])]
        cls.prepared = [prepare_record(row,cls.compilers,cls.directory / str(i))
                        for i,row in enumerate(cls.originals)]

    def verifier(self):
        self.assertIsNotNone(importlib.util.find_spec('scripts.analysis.prepare_evidence_controls'),
                             'Prepared control verifier and CPU preparation helper are missing')
        from scripts.analysis.prepare_evidence_controls import verify_prepared_controls
        return verify_prepared_controls

    def test_accepts_bound_ast_and_preserves_explicit_compiler_failure(self):
        proof=self.verifier()(self.originals,self.prepared)
        self.assertEqual(proof['model_calls'],0)
        self.assertEqual(proof['records'],2)
        self.assertEqual([r['compiler_status'] for r in proof['cases']],['ok','failed'])
        self.assertEqual(self.prepared[1]['source'],self.originals[1]['source'])

    def test_retries_must_match_attempted_versions_statuses_and_total(self):
        verify = self.verifier()
        history = self.prepared[1]['ast_preparation'].get('compiler_attempts', [])
        if len(history) < 2:
            self.skipTest('Two compatible compiler versions required')
        verify(self.originals, self.prepared)
        for change in ('total', 'duplicate', 'intermediate', 'last'):
            with self.subTest(change=change):
                modified = copy.deepcopy(self.prepared)
                receipt = modified[1]['ast_preparation']
                attempts = receipt['compiler_attempts']
                if change == 'total':
                    receipt['compiler_calls'] += 1
                elif change == 'duplicate':
                    attempts[0]['version'] = attempts[-1]['version']
                elif change == 'intermediate':
                    attempts[0]['status'] = 'ok'
                else:
                    attempts[-1]['status'] = 'ok'
                with self.assertRaises(ValueError):
                    verify(self.originals, modified)

    def test_rejects_dropped_reordered_or_duplicate_controls(self):
        verify=self.verifier()
        for changed in (self.prepared[:-1],list(reversed(self.prepared)),[self.prepared[0]]*2):
            with self.subTest(ids=[r['id'] for r in changed]),self.assertRaises(ValueError):
                verify(self.originals,changed)

    def test_rejects_identity_source_truth_report_and_extra_metadata_changes(self):
        verify=self.verifier()
        for field,value in [('id','other'),('source','contract Replaced {}'),('truth','SWC-104'),
                            ('evidence',[]),('tool_runs',[]),('filename','Other.sol'),('injected',True)]:
            changed=copy.deepcopy(self.prepared);changed[0][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):verify(self.originals,changed)

    def test_rejects_unbound_tampered_and_resealed_wrong_snapshot_ast(self):
        verify=self.verifier()
        unbound={'ast':{'nodeType':'SourceUnit','src':'0:1:0'}}
        tampered=copy.deepcopy(self.prepared[0]['compiler_ast'])
        tampered['files']['C.sol']['ast']['src']='0:1:0'
        wrong=copy.deepcopy(self.prepared[0]['compiler_ast'])
        wrong['provenance']['inputs']['C.sol']['sha256']='0'*64
        for artifact in (unbound,tampered,seal(wrong)):
            changed=copy.deepcopy(self.prepared);changed[0]['compiler_ast']=artifact
            with self.subTest(schema=artifact.get('schema')),self.assertRaises(ValueError):
                verify(self.originals,changed)

    def test_failure_diagnostics_do_not_bypass_source_binding(self):
        changed=copy.deepcopy(self.prepared)
        artifact=changed[1]['compiler_ast']
        artifact['provenance']['inputs']['C.sol']['sha256']='0'*64
        changed[1]['compiler_ast']=seal(artifact)
        with self.assertRaises(ValueError):self.verifier()(self.originals,changed)

    def test_rejects_native_artifact_bound_to_another_source(self):
        verify=self.verifier()
        from contract_evidence.confirmations.static_confirmation import seal as native_seal
        changed=copy.deepcopy(self.prepared)
        changed[0]['static_confirmation']=native_seal(dict(schema='elsa-slither-failure-v1',
            backend='slither',status='failed',calls=[],source_sha256='0'*64))
        with self.assertRaises(ValueError):verify(self.originals,changed)

    def test_reports_actual_arithmetic_findings_in_native_coverage(self):
        verify=self.verifier()
        from contract_evidence.confirmations.arithmetic_confirmation import analyze_source
        original=dict(id='arithmetic',source='pragma solidity ^0.4.24; contract C { '
            'function f(uint8 x) public pure returns(uint8) { return x+1; } }',evidence=[])
        prepared=prepare_record(original,self.compilers,self.directory/'arithmetic-coverage')
        self.assertEqual(prepared['compiler_ast']['status'],'ok')
        artifact=analyze_source(original['source'],python=ROOT/'.venv-elsa/bin/python',
            solc=prepared['compiler_ast']['provenance']['compiler']['path'])
        self.assertEqual(len(artifact['findings']),1)
        prepared['arithmetic_confirmation']=artifact
        proof=verify([original],[prepared])
        self.assertEqual(proof['cases'][0]['native']['arithmetic_confirmation']['item_count'],1)

    def test_cli_creates_self_contained_cpu_artifacts_and_refuses_overwrite(self):
        self.verifier()
        directory=Path(tempfile.mkdtemp(dir=self.directory))
        source=directory/'original.json';source.write_text(json.dumps(self.originals))
        output=directory/'prepared'
        command=[sys.executable,str(ROOT/'scripts/analysis/prepare_evidence_controls.py'),
                 '--input',str(source),'--output',str(output),'--compiler-directory',str(self.compilers),
                 '--python',str(ROOT/'.venv-elsa/bin/python')]
        run=subprocess.run(command,capture_output=True,text=True,timeout=120)
        self.assertEqual(run.returncode,0,run.stderr)
        records=json.loads((output/'records.json').read_text())
        proof=json.loads((output/'provenance.json').read_text())
        self.assertEqual((output/'original-records.json').read_bytes(),source.read_bytes())
        self.assertEqual(proof['input_sha256'],hashlib.sha256(source.read_bytes()).hexdigest())
        self.assertEqual(proof['model_calls'],0)
        for key in ('static_confirmation','arithmetic_confirmation','reentry_confirmation'):
            self.assertEqual(records[0][key]['status'],'ok')
            self.assertNotIn(key,records[1])
            self.assertTrue((output/'artifacts/00000'/f'{key}.json').is_file())
        self.assertEqual(proof['cases'][1]['compiler_status'],'failed')
        self.verifier()(self.originals,records)
        before=(output/'records.json').read_bytes()
        again=subprocess.run(command,capture_output=True,text=True,timeout=30)
        self.assertNotEqual(again.returncode,0)
        self.assertEqual((output/'records.json').read_bytes(),before)


if __name__=='__main__':unittest.main()
