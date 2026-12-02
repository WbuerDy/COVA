import math
import unittest

try:
    from contract_evidence.learning import neural_decision_training as decision
except ImportError:
    decision = None
from contract_evidence.learning.neural_anchor_schema import freeze_query


class CharacterTokenizer:
    eos_token_id = 2
    pad_token_id = 0
    def encode(self, text, add_special_tokens=False): return [ord(c) + 10 for c in text]
    def apply_chat_template(self, messages, tokenize=True, add_generation_prompt=False, return_dict=False):
        prefix = self.encode('SYS:' + messages[0]['content'] + '\nUSR:' + messages[1]['content'] + '\nASSIST:')
        return prefix if add_generation_prompt else prefix + self.encode(messages[2]['content']) + [2, 20]


def query():
    return freeze_query(dict(task='map_report', tool='smartcheck', rule_id='REAL_RULE', description='alarm',
        file='a.sol', snapshot_id='s', allowed_swc_ids=['SWC-101', 'SWC-107'],
        allowed_nodes=[dict(ast_node_id=i, kind='FunctionCall', code='f()', sink_kind=None, context_only=False) for i in (7, 8)],
        bindings={str(i): dict(file='a.sol', snapshot_id='s', start=i, end=i+2, kind='FunctionCall', function_ast_id=1) for i in (7,8)}))


class DecisionTrainingTests(unittest.TestCase):
    def setUp(self): self.assertIsNotNone(decision, 'decision objective is not implemented')

    def test_only_actual_whole_response_trie_branch_positions_receive_labels(self):
        tokenizer = CharacterTokenizer(); q = query()
        row = {'query': q, 'positive_targets': [dict(target={'swc_id':'SWC-107','ast_node_id':7}, atomic_group_id='a', finding_ids=['f'])]}
        feature = decision.encode_decision_row(row, tokenizer, 8192)[0]
        labels = feature['labels']; positions = [i for i, value in enumerate(labels) if value != -100]
        self.assertEqual(len(positions), 3)  # null/category, category last digit, AST digit
        self.assertTrue(all(len(d['allowed_token_ids']) > 1 for d in feature['decisions']))
        self.assertTrue(all(labels[d['position']] in d['allowed_token_ids'] for d in feature['decisions']))
        self.assertEqual(labels[-2:], [-100, -100])  # EOS and template newline are forced
        self.assertEqual(sum(feature['attention_mask']), len(feature['input_ids']))
        with self.assertRaisesRegex(ValueError, 'truncation'):
            decision.encode_decision_row(row, tokenizer, 8)

    def test_noncompositional_chat_or_response_tokenization_fails_closed(self):
        class BadTokenizer(CharacterTokenizer):
            def apply_chat_template(self, *args, **kwargs):
                result = super().apply_chat_template(*args, **kwargs)
                if not kwargs.get('add_generation_prompt'): result[-3] = 999
                return result
        row = {'query': query(), 'positive_targets': [dict(target={'swc_id':'SWC-107','ast_node_id':7}, atomic_group_id='a')]}
        with self.assertRaisesRegex(ValueError, 'whole canonical'):
            decision.encode_decision_row(row, BadTokenizer(), 8192)

    def test_distinct_atomic_targets_share_weight_and_equivalent_pointers_do_not_duplicate_it(self):
        positives = [dict(target={'swc_id':'SWC-107','ast_node_id':7}, atomic_group_id='a'),
                     dict(target={'swc_id':'SWC-107','ast_node_id':8}, atomic_group_id='a'),
                     dict(target={'swc_id':'SWC-101','ast_node_id':7}, atomic_group_id='b')]
        features = decision.encode_decision_row({'query':query(),'positive_targets':positives}, CharacterTokenizer(), 8192)
        self.assertEqual([r['weight'] for r in features], [.25, .25, .5])
        padded = decision.pad_decision_features(features, 0)
        self.assertEqual(len(padded['decisions']), 3)
        self.assertTrue(all(v == -100 for v, a in zip(padded['labels'][0],padded['attention_mask'][0]) if not a))

    def test_loss_is_allowed_children_normalized_and_outside_logits_have_zero_gradient(self):
        import torch
        logits = torch.zeros((1,4,6), requires_grad=True)
        decisions = [[{'position':2, 'allowed_token_ids':[1,4], 'target_token_id':4}]]
        loss = decision.constrained_decision_loss(logits, decisions, [1.0])
        self.assertAlmostEqual(loss.item(), math.log(2), places=6)
        loss.backward()
        self.assertAlmostEqual(logits.grad[0,1,4].item(), -.5)
        self.assertAlmostEqual(logits.grad[0,1,1].item(), .5)
        self.assertEqual(logits.grad[0,1,5].item(), 0)
        self.assertEqual(logits.grad[0,2].abs().sum().item(), 0)

    def test_checkpoint_ties_prefer_fewer_targets_then_loss_then_earlier_epoch(self):
        better = decision.checkpoint_is_better
        a = dict(atomic_set_recall=.8, emitted_targets=9, decision_loss=.2, epoch=1)
        self.assertTrue(better(a, None))
        self.assertTrue(better(dict(a, emitted_targets=8, decision_loss=.4), a))
        self.assertTrue(better(dict(a, decision_loss=.1), a))
        self.assertFalse(better(dict(a, epoch=2), a))

class DecisionCorpusBalanceTests(unittest.TestCase):
    def test_duplicate_native_queries_cannot_overweight_one_public_finding_site(self):
        self.assertIsNotNone(decision)
        def row(atomic, pointer):
            return dict(source_sha256='s',query=query(),positive_targets=[dict(
                target=dict(swc_id='SWC-107',ast_node_id=pointer),atomic_group_id=atomic,finding_ids=['finding'])])
        features = decision.encode_decision_corpus([row('a',7),row('a',7),row('b',8)],CharacterTokenizer(),8192)
        self.assertEqual([f['weight'] for f in features],[.75,.75,1.5])


class DecisionTrainerPreflightTests(unittest.TestCase):
    def test_native_yield_gate_blocks_training_without_affecting_cpu_preprocessing(self):
        try:
            from scripts.training import train_neural_candidate_recall as train
        except ImportError:
            train = None
        self.assertIsNotNone(train, 'fresh native decision trainer is not implemented')
        args = train.parser().parse_args(['--output','fresh'])
        self.assertEqual((args.rank,args.lora_alpha,args.max_new_proposals),(16,32,3))
        self.assertFalse(hasattr(args,'resume_from_checkpoint'))
        manifest = dict(protocol='neural-anchors-v1',native_supervision_schema='neural-native-supervision-v1',
                        compiler_binding_schema='primary-source-v2',training_ready=False,
                        yield_report={'training_authorized':False})
        train.require_native_protocol(manifest,preprocess_only=True)
        with self.assertRaisesRegex(ValueError,'native yield'):
            train.require_native_protocol(manifest)

class DecisionTrainerSafetyTests(unittest.TestCase):
    def test_boolean_yield_claim_cannot_override_fixed_measured_group_and_target_minima(self):
        from scripts.training import train_neural_candidate_recall as train
        manifest=dict(protocol='neural-anchors-v1',native_supervision_schema='neural-native-supervision-v1',
            compiler_binding_schema='primary-source-v2',training_ready=True,
            yield_report=dict(training_authorized=True,deployable={'train':{'targets':29,'groups':10},'validation':{'targets':10,'groups':5}}))
        with self.assertRaisesRegex(ValueError,'native yield'):
            train.require_native_protocol(manifest)

    def test_custom_trainer_loss_uses_causal_branch_choices_and_ignores_constant_labels(self):
        import torch
        from types import SimpleNamespace
        from scripts.training import train_neural_candidate_recall as train
        logits=torch.zeros((1,4,6),requires_grad=True)
        class Model:
            def __call__(self,**inputs):
                if 'labels' in inputs: raise AssertionError('whole-response labels reached model CE')
                return SimpleNamespace(logits=logits)
        cls=train.make_decision_trainer_class()
        loss=cls.compute_loss(None,Model(),dict(input_ids=torch.tensor([[0,1,4,0]]),attention_mask=torch.tensor([[1,1,1,0]]),
            labels=torch.tensor([[-100,-100,4,-100]]),decisions=[[dict(position=2,allowed_token_ids=[1,4],target_token_id=4)]],weights=[2.0]))
        self.assertAlmostEqual(loss.item(),2*math.log(2),places=6)
        loss.backward()
        self.assertEqual(logits.grad[0,1,4].item(),-1.0)
        self.assertEqual(logits.grad[0,1,5].item(),0)

class DecisionAccumulationTests(unittest.TestCase):
    def test_custom_example_mean_loss_keeps_trainer_gradient_accumulation_scaling(self):
        import tempfile
        import torch
        from scripts.training import train_neural_candidate_recall as train
        class Tiny(torch.nn.Module):
            def __init__(self):
                super().__init__(); self.weight=torch.nn.Parameter(torch.zeros((6,6)))
            def forward(self,input_ids,attention_mask=None,**kwargs):
                return {'logits':self.weight[input_ids]}
        with tempfile.TemporaryDirectory() as tmp:
            args=train.parser().parse_args(['--output',tmp])
            cls=train.make_decision_trainer_class()
            trainer=cls(model=Tiny(),args=train.build_training_arguments(args,use_cpu=True),
                train_dataset=[{'input_ids':[1]}],eval_dataset=[{'input_ids':[1]}])
            self.assertFalse(trainer.model_accepts_loss_kwargs)
            self.assertFalse(trainer.loss_is_scaled_for_ga)
