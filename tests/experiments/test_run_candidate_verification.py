import hashlib
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

from scripts.experiments import run_candidate_verification as cli
from tests.evidence.model import test_cluster_audit as fixtures


class CandidateVerificationCliTests(unittest.TestCase):
    def test_run_and_replay_verify_the_same_actual_claims_without_loading_a_model(self):
        fixture=fixtures.ClusterAuditTests()
        fixture.setUp()
        for card in fixture.mat['cards'].values():
            card['observations']=[]
        raw=json.dumps(dict(mechanism='The payment amount is not bound to the checked account.',
                 actual_impact='The payment changes that account balance.',constraints='The check concerns availability.',
                 operation_line=3,operation_quote='send(value)',effect_line=4,effect_quote='balance -= value',
                 decision='supported'))
        tokenizer=types.SimpleNamespace(apply_chat_template=lambda m,**k:json.dumps(m),encode=lambda s,**k:list(s))
        modules={'transformers':types.SimpleNamespace(AutoTokenizer=types.SimpleNamespace(from_pretrained=lambda *a,**k:tokenizer)),
                 'vllm':types.SimpleNamespace(LLM=lambda **k:object())}
        calls=[]
        def generate(jobs,model,tok,ctx,directory,stage):
            out={}
            for (cid,family),messages,_,_ in jobs:
                prompt=tok.apply_chat_template(messages)
                self.assertIn('Existing concrete review.',prompt)
                out[cid,family]=dict(id=cid,view=family,called=True,finish_reason='stop',error=None,raw=raw,
                    input_tokens=len(tok.encode(prompt)),output_tokens=10,prompt_sha256=hashlib.sha256(prompt.encode()).hexdigest())
            cli.atomic_json(directory/(stage+'-00000.json'),list(out.values()))
            calls.append(len(jobs))
            return out
        with tempfile.TemporaryDirectory() as tmp, patch.dict(sys.modules,modules), patch.object(cli,'installed_version',return_value='test'):
            d=Path(tmp)
            for filename,obj in [('config.json',dict(max_position_embeddings=100000)),('verified-manifest.json',dict(revision='r')),
                ('input.json',[dict(id='sample',judgment_material=fixture.mat)]),
                ('ledger.json',[dict(id='sample',cluster_ledger=fixture.ledger)]),
                ('proposals.json',[dict(id='sample',snapshots=['s'],retained=['custom'],findings={'custom':dict(citations=[
                    dict(origin='source_diagnosis',file='F1',snapshot='s',line=3,quote='send(value);',claim='Existing concrete review.')])})])]:
                (d/filename).write_text(json.dumps(obj))
            argv=['--model',tmp,'--input',str(d/'input.json'),'--ledgers',str(d/'ledger.json'),'--proposals',str(d/'proposals.json')]
            with patch.object(cli,'generate',side_effect=generate):
                cli.main(argv+['--output',str(d/'run')])
                cli.main(argv+['--verify-run',str(d/'run')])
                self.assertEqual(calls,[1])
                report=json.loads((d/'run'/'reports.json').read_text())[0]
                self.assertEqual(report['before'],['custom'])
                self.assertEqual(report['native'],['custom'])
                self.assertEqual(report['source'],[])
                matrix=d/'run'/'verification-00000.json'
                matrix.write_text(matrix.read_text().replace('The payment amount','A different amount'))
                with self.assertRaises(ValueError):
                    cli.main(argv+['--verify-run',str(d/'run')])
