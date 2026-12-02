import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from scripts.experiments.run_neural_candidate_ablation import inference_input, validate_prediction_inventory, seal_files, verify_seal
from contract_evidence.learning.neural_anchor_schema import freeze_query

class NeuralAblationTests(unittest.TestCase):
    def test_input_whitelist_discards_truth_annotations_and_unknown_fields(self):
        actual=inference_input({'id':'a','source':'contract X{}','truth':'SWC-107','annotation':{'target':7},'filename':'a.sol','prompt':'secret'})
        self.assertEqual(set(actual),{'id','source','filename'})
    def test_inventory_requires_once_per_query_and_bound_hashes(self):
        q=freeze_query({'task':'map_report'})
        row={'query_id':q['id'],'query_sha256':q['query_sha256'],'model_identity':{'base_revision':'488639f1ff808d1d3d0ba301aef8c11461451ec5','adapter_sha256':None,'run_id':'base'},'raw_response':'{}'}
        validate_prediction_inventory([q],{'predictions':[row],'rejected':[]})
        for bad in ({'predictions':[],'rejected':[]},{'predictions':[row,row],'rejected':[]},{'predictions':[{**row,'query_sha256':'forged'}],'rejected':[]}):
            with self.assertRaises(ValueError):validate_prediction_inventory([q],bad)
    def test_native_cache_roundtrip_keeps_queries_and_source_validated_pool(self):
        from tests.collection.test_semantic_alignment import compiled,report,CALL_SOURCE
        from scripts.experiments.run_neural_candidate_ablation import prepare_native,prepare_queries,read
        from contract_evidence.collection.candidates import align_candidates
        from contract_evidence.collection.neural_candidates import build_neural_queries,augment_candidate_pool
        from contract_evidence.evaluations.neural_candidate_validation import validate_pool
        source=CALL_SOURCE
        record=compiled(source,[report(source,'unknown',category='unknown',lines=[4])]);record['id']='tiny'
        live=align_candidates(record)
        expected=build_neural_queries(record,live)
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);inputs=root/'records.json';inputs.write_text(json.dumps([record]));output=root/'new'
            prepare_native(inputs,output,expected_count=1);prepare_queries(output)
            config=read(output/'config.json')
            self.assertIn('contract_evidence/collection/candidates.py',config['code_hashes'])
            self.assertIn('contract_evidence/source/source_index.py',config['code_hashes'])
            self.assertEqual(config['code_hashes'],read(output/'native-generation-manifest.json')['implementation_after'])
            cached=read(output/'native/tiny.json');actual=read(output/'queries/tiny.json')
            self.assertEqual(actual,expected)
            q=actual['queries'][0];sink=next(n['ast_node_id'] for n in q['allowed_nodes'] if n['sink_kind'])
            wire=dict(query_id=q['id'],query_sha256=q['query_sha256'],model_identity=dict(base_revision='488639f1ff808d1d3d0ba301aef8c11461451ec5',adapter_sha256=None,run_id='tiny'),raw_response=json.dumps(dict(swc_id='SWC-107',ast_node_id=sink)))
            baseline=augment_candidate_pool(record,cached,[]);pool=augment_candidate_pool(record,cached,[wire])
            audit=validate_pool(record,cached,pool,baseline)
            self.assertEqual(audit['issues'],[])
            self.assertTrue(any(e['witnessed_links'] for e in pool['entries']))
    def test_annotation_evaluator_cannot_run_until_all_seals_pass(self):
        from scripts.experiments.run_neural_candidate_ablation import evaluate
        with patch('scripts.experiments.run_neural_candidate_ablation.verify_seal',side_effect=ValueError('missing sealed arm')),patch('contract_evidence.evaluations.neural_candidate_validation.evaluate_sealed') as delayed:
            with self.assertRaises(ValueError):evaluate('/unused','/labels-must-never-open.json')
            delayed.assert_not_called()
    def test_seal_detects_changed_inputs_before_annotation_can_open(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);(root/'input.json').write_text('{}')
            seal_files(root,'seal.json',['input.json'])
            verify_seal(root,'seal.json')
            (root/'input.json').write_text('{"truth":1}')
            with self.assertRaises(ValueError):verify_seal(root,'seal.json')

if __name__=='__main__':unittest.main()
