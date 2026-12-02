"""CPU contract checks; no local model is loaded."""
import unittest
from contract_evidence.runtime.neural_anchor_inference import TokenTrie, batch_prefix_constraint, validate_identity, infer_queries
from tests.learning.test_neural_anchor_schema import query
from contract_evidence.learning.neural_anchor_schema import freeze_query

class CharacterTokenizer:
    eos_token_id=0
    pad_token_id=0
    def encode(self,text,add_special_tokens=False): return [ord(c)+1 for c in text]
    def decode(self,ids,skip_special_tokens=True): return ''.join(chr(i-1) for i in ids if i)
    def apply_chat_template(self,messages,tokenize=True,add_generation_prompt=True,return_dict=False):
        return self.encode(str(messages))

class NeuralInferenceTests(unittest.TestCase):
    def test_transformers_mapping_default_requests_explicit_token_list(self):
        from contract_evidence.runtime.neural_anchor_inference import prepare_query
        class MappingTokenizer(CharacterTokenizer):
            def apply_chat_template(self, messages, tokenize=True, add_generation_prompt=True, return_dict=True):
                tokens = super().apply_chat_template(messages, tokenize, add_generation_prompt)
                return {'input_ids': tokens, 'attention_mask': [1] * len(tokens)} if return_dict else tokens
        prepared = prepare_query(query(), MappingTokenizer(), 10000)
        self.assertTrue(prepared['input_ids'])
        self.assertTrue(all(type(token) is int for token in prepared['input_ids']))

    def test_trie_only_accepts_complete_allowed_json_then_eos(self):
        tok=CharacterTokenizer(); good='{"swc_id":"SWC-107","ast_node_id":123}'
        trie=TokenTrie([tok.encode(good)+[0]])
        self.assertEqual(trie.allowed(tok.encode(good)),[0])
        self.assertEqual(trie.allowed(tok.encode(good.replace('123','124'))),[])
        self.assertEqual(trie.allowed([]),[ord('{')+1])
    def test_batch_prefix_uses_padded_width_and_fails_unknown_batch(self):
        a=TokenTrie([[7,8,0]]); b=TokenTrie([[9,0]])
        fn=batch_prefix_constraint([a,b],3)
        self.assertEqual(fn(0,[0,2,3]),[7])
        self.assertEqual(fn(0,[0,2,3,7]),[8])
        self.assertEqual(fn(1,[4,5,6]),[9])
        with self.assertRaises(ValueError): fn(2,[0,2,3])
        with self.assertRaises(ValueError): fn(0,[2])
        with self.assertRaises(ValueError): fn(0,[0,2,3,99])
    def test_completed_shorter_row_can_receive_repeated_eos_in_longer_batch(self):
        trie=TokenTrie([[7,0],[8,9,0]])
        fn=batch_prefix_constraint([trie],2)
        self.assertEqual(fn(0,[2,3,7,0]),[0])
        self.assertEqual(fn(0,[2,3,7,0,0]),[0])
        padded=batch_prefix_constraint([trie],2,pad_token_id=99)
        self.assertEqual(padded(0,[2,3,7,0,99]),[0])
    def test_overflow_and_stale_queries_rejected_before_generation(self):
        q=query(); calls=[]
        identity={'base_revision':'488639f1ff808d1d3d0ba301aef8c11461451ec5','adapter_sha256':None,'run_id':'r1'}
        result=infer_queries([q],CharacterTokenizer(),None,identity,max_length=2,generate_batch=lambda b:calls.append(b))
        self.assertEqual(calls,[])
        self.assertEqual(len(result['rejected']),1)
        self.assertIn('overlength',result['rejected'][0]['reason'])
        q['bindings']['12']['start']=1
        result=infer_queries([q],CharacterTokenizer(),None,identity,max_length=10000,generate_batch=lambda b:calls.append(b))
        self.assertEqual(calls,[])
        self.assertIn('hash_mismatch',result['rejected'][0]['reason'])
    def test_oom_split_keeps_complete_wire_inventory_and_parses_answers(self):
        identity={'base_revision':'488639f1ff808d1d3d0ba301aef8c11461451ec5','adapter_sha256':None,'run_id':'r1'}
        queries=[freeze_query(dict(query(),description=str(i))) for i in range(3)]
        def generate(batch):
            if len(batch)>1:raise RuntimeError('CUDA out of memory')
            return ['{"swc_id":"SWC-107","ast_node_id":12}']
        result=infer_queries(queries,CharacterTokenizer(),None,identity,max_length=10000,batch_size=3,generate_batch=generate)
        self.assertEqual(len(result['predictions']),3)
        self.assertEqual(result['rejected'],[])
        self.assertEqual(set(result['predictions'][0]),{'query_id','query_sha256','model_identity','raw_response'})
        self.assertEqual(sum(e['kind']=='oom_retry' for e in result['events']),2)
    def test_malformed_generated_response_is_a_rejection_not_a_signal(self):
        identity={'base_revision':'488639f1ff808d1d3d0ba301aef8c11461451ec5','adapter_sha256':None,'run_id':'r1'}
        result=infer_queries([query()],CharacterTokenizer(),None,identity,max_length=10000,generate_batch=lambda b:['{"swc_id":"SWC-107","ast_node_id":999}'])
        self.assertEqual(result['predictions'],[])
        self.assertEqual(len(result['rejected']),1)
        self.assertIn('invalid_response',result['rejected'][0]['reason'])
    def test_identity_requires_immutable_base_adapter_and_run(self):
        good={'base_revision':'488639f1ff808d1d3d0ba301aef8c11461451ec5','adapter_sha256':None,'run_id':'r1'}
        self.assertEqual(validate_identity(good),good)
        for bad in ({**good,'adapter_sha256':'old'}, {**good,'run_id':''}, {**good,'extra':True}):
            with self.assertRaises(ValueError):validate_identity(bad)

if __name__=='__main__': unittest.main()
