import unittest
from scripts.training import train_neural_anchors as training

class NeuralAnchorTrainingTests(unittest.TestCase):
    def test_fresh_training_defaults_and_preflight(self):
        args=training.parser().parse_args(['--output','new','--preprocess-only'])
        self.assertEqual((args.rank,args.lora_alpha,args.epochs,args.max_length,args.batch_size,args.gradient_accumulation_steps),(16,32,3,3072,2,4))
        self.assertFalse(hasattr(args,'resume_from_checkpoint'))
        built=training.build_training_arguments(args,use_cpu=True)
        self.assertTrue(built.bf16)
        self.assertEqual(built.save_strategy.value,'epoch')
        self.assertEqual(built.eval_strategy.value,'epoch')
        self.assertTrue(built.load_best_model_at_end)

    def test_rejects_old_protocol_corpus(self):
        with self.assertRaisesRegex(ValueError,'protocol'):
            training.require_fresh_protocol({'manifest':{'schema':'old'}})

class ValidationPointerMetricsTests(unittest.TestCase):
    def test_complete_denominator_rejects_and_paired_null(self):
        rows=[{'query':{'id':'a'},'target':{'swc_id':'SWC-107','ast_node_id':7}}, {'query':{'id':'b'},'target':{'swc_id':None,'ast_node_id':None}}, {'query':{'id':'c'},'target':{'swc_id':'SWC-101','ast_node_id':8}}]
        predictions=[{'query_id':'a','raw_response':'{"swc_id":"SWC-107","ast_node_id":7}'}, {'query_id':'b','raw_response':'{"swc_id":null,"ast_node_id":null}'}]
        metrics=training.score_validation_predictions(rows,predictions)
        self.assertEqual(metrics['rows'],3)
        self.assertEqual(metrics['exact_pair_correct'],2)
        self.assertEqual(metrics['missing_or_rejected'],1)
        self.assertEqual(metrics['exact_pair_accuracy'],2/3)

class CompilerBindingProtocolTests(unittest.TestCase):
    def test_old_neural_corpus_without_primary_binding_is_not_trainable(self):
        with self.assertRaisesRegex(ValueError,'compiler binding'):
            training.require_fresh_protocol({'manifest':{'protocol':'neural-anchors-v1'}})
