import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from contract_evidence.collection.recall_build import prepare
from contract_evidence.common.schema import digest, source_digest
from contract_evidence.compiler.compiler_ast import SCHEMA
from tests.support.paths import PROJECT_ROOT


def historical(version):
    primary, cid = 'example.sol', 'example'
    source = f'pragma solidity {version};\ncontract Sample {{ function ping() public {{}} }}\n'
    binary = PROJECT_ROOT / f'.local-runtime/solcx/solc-v{version}'
    snapshot = source_digest(source)
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / primary).write_text(source)
        command = [str(binary), '--combined-json', 'ast', primary]
        result = subprocess.run(command, cwd=tmp, capture_output=True, check=True)
    ast = json.loads(result.stdout)['sources'][primary]['AST']
    hashes = [dict(path='raw/ast.'+stream, sha256=hashlib.sha256(value).hexdigest(), bytes=len(value))
              for stream,value in [('stdout',result.stdout),('stderr',result.stderr)]]
    old = dict(format='full-solc-combined-json-ast', sample_id=cid, snapshot_id=snapshot, status='ok', ast=ast,
        provenance=dict(snapshot_id=snapshot, input_source=dict(sha256=snapshot, bytes=len(source.encode())),
            compiler=dict(path=str(binary), version=version, sha256=hashlib.sha256(binary.read_bytes()).hexdigest()),
            execution=dict(command=command, returncode=0, external_timeout=False, raw_files=hashes)))
    material = dict(sources=[dict(snapshot=snapshot, file='F1', offset=0, compiler=version,
        lines={str(i): s for i,s in enumerate(source.splitlines(),1) if s.strip()})])
    return dict(id=cid, filename=primary, source=source, snapshot_id=snapshot, compiler_ast=old), material


class LegacyRecallBuildTests(unittest.TestCase):
    def test_reproduces_legacy_then_seals_distinct_deterministic_compact_build(self):
        raw, m = historical('0.4.24')
        before = copy.deepcopy(raw)
        new, receipt = prepare(raw, m)
        self.assertEqual(raw, before)
        self.assertEqual(receipt['status'], 'recompiled_for_recall')
        self.assertEqual(receipt['legacy_artifact_sha256'], digest(before['compiler_ast']))
        self.assertEqual(receipt['new_compilation_id'], new['compiler_ast']['integrity_sha256'])
        self.assertEqual(receipt['receipt_sha256'], digest({k:v for k,v in receipt.items() if k!='receipt_sha256'}))
        self.assertEqual(new['compiler_ast']['schema'], SCHEMA)
        self.assertEqual(new['compiler_ast']['files']['example.sol']['ast']['nodeType'], 'SourceUnit')
        self.assertEqual(prepare(raw, m), (new, receipt))
        self.assertEqual(prepare(new, m), (new, None))

    def test_original_compiler_without_compact_output_has_explicit_abstention(self):
        raw, m = historical('0.4.9')
        untouched, receipt = prepare(raw, m)
        self.assertEqual(untouched, raw)
        self.assertEqual(receipt['status'], 'legacy_format_unavailable')
        self.assertIn('legacy_stdout_sha256', receipt)
        self.assertNotIn('new_compilation_id', receipt)

    def test_source_build_artifact_and_material_mismatches_fail_closed(self):
        raw, m = historical('0.4.24')
        for key in ('snapshot', 'binary', 'ast', 'stdout', 'material', 'command'):
            with self.subTest(key=key):
                x, y = copy.deepcopy(raw), copy.deepcopy(m)
                p = x['compiler_ast']['provenance']
                if key=='snapshot': x['source']+='\n'
                if key=='binary': p['compiler']['sha256']='0'*64
                if key=='ast': x['compiler_ast']['ast']['children']=[]
                if key=='stdout': p['execution']['raw_files'][0]['sha256']='0'*64
                if key=='material': y['sources'][0]['compiler']='0.4.25'
                if key=='command': p['execution']['command'].insert(1,'--optimize')
                with self.assertRaises(ValueError):
                    prepare(x,y)
