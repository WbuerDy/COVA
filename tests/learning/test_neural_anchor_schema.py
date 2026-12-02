import copy
import json
import unittest
from contract_evidence.learning import neural_anchor_schema as schema


def query():
    return schema.freeze_query(dict(task='map_report', tool='slither', rule_id='unknown',
        description='native description', code='x.call(""); // SECRET', allowed_swc_ids=['SWC-107'],
        allowed_nodes=[dict(ast_node_id=12,kind='FunctionCall',code='x.call("")',sink_kind='external_call',context_only=False)],
        file='PRIVATE.sol',snapshot_id='snapshot',scope_ast_id=2,parent_report_ids=['PRIVATE'],
        bindings={'12':dict(file='PRIVATE.sol',snapshot_id='snapshot',start=0,end=10,kind='FunctionCall',function_ast_id=2,graph_node_id='n')},
        builder_options=dict(max_nodes=24,max_code_chars=6500)))


class AnchorSchemaTests(unittest.TestCase):
    def test_exact_pairs_fail_closed(self):
        q=query()
        self.assertTrue(schema.parse_anchor_prediction('{"swc_id":"SWC-107","ast_node_id":12}',q)['valid'])
        for payload in [dict(swc_id='SWC-107',ast_node_id=True),dict(swc_id='SWC-107',ast_node_id=99),dict(swc_id=None,ast_node_id=12),dict(swc_id='SWC-999',ast_node_id=12),dict(swc_id='SWC-107',ast_node_id=12,valid=True)]:
            self.assertFalse(schema.parse_anchor_prediction(json.dumps(payload),q)['valid'])
        self.assertEqual(schema.response_options(q), ['{"swc_id":null,"ast_node_id":null}','{"swc_id":"SWC-107","ast_node_id":12}'])
    def test_prompt_ignores_private_and_annotation_fields(self):
        q=query(); q.update(target='TARGET',annotation='ANNOTATION',class_name='CLASS')
        text=json.dumps(schema.anchor_messages(q))
        for hidden in ['PRIVATE','TARGET','ANNOTATION','CLASS','SECRET']:
            self.assertNotIn(hidden,text)
    def test_full_private_binding_is_hashed(self):
        q=query(); changed=copy.deepcopy(q); changed['bindings']['12']['start']=1
        self.assertNotEqual(schema.freeze_query(changed)['id'],q['id'])
        self.assertFalse(schema.parse_anchor_prediction('{"swc_id":null,"ast_node_id":null}',changed)['valid'])
    def test_encoder_masks_only_prompt_and_rejects_oversize(self):
        q=query(); target=dict(swc_id='SWC-107',ast_node_id=12)
        row=dict(id='r',query=q,target=target,messages=schema.anchor_messages(q)+[dict(role='assistant',content=json.dumps(target,separators=(',',':')))],provenance={})
        class Tokenizer:
            def apply_chat_template(self,messages,tokenize=True,add_generation_prompt=False,return_dict=True):
                text=''.join(m['role']+':'+m['content']+'\n' for m in messages)
                if add_generation_prompt:text+='assistant:'
                tokens = list(text.encode())
                return {'input_ids': tokens} if return_dict else tokens
        row=json.loads(json.dumps(row,sort_keys=True))
        encoded=schema.encode_anchor_training_row(row,Tokenizer(),10000)
        self.assertIn(-100,encoded['labels']); self.assertEqual(encoded['input_ids'][-10:],encoded['labels'][-10:])
        with self.assertRaises(ValueError):schema.encode_anchor_training_row(row,Tokenizer(),10)
        row['messages'][-1]['content']='{}'
        with self.assertRaises(ValueError):schema.encode_anchor_training_row(row,Tokenizer(),10000)
