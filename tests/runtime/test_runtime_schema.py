"""Optional CPU-only checks against the deployed grammar validator."""
import importlib.util
import json
import unittest

from contract_evidence.runtime.workflow import analyze


class CountingTokenizer:
    fingerprint='schema-test-only'
    def count(self,messages):
        return len(json.dumps(messages))


@unittest.skipUnless(importlib.util.find_spec('vllm'),'Optional deployed vLLM dependency')
class RuntimeSchemaTests(unittest.TestCase):
    def test_full_verify_and_classify_schemas_compile_with_installed_backend(self):
        from vllm.sampling_params import SamplingParams, StructuredOutputsParams
        from vllm.v1.structured_output.backend_xgrammar import validate_xgrammar_grammar
        phases=[]
        tokenizer=CountingTokenizer()
        def transport(url,payload,timeout):
            schema=payload['response_format']['json_schema']['schema']
            validate_xgrammar_grammar(SamplingParams(structured_outputs=StructuredOutputsParams(json=schema)))
            data=json.loads(payload['messages'][-1]['content']);phases.append(data['phase'])
            value=(dict(checks={c['id']:dict(verdict='refuted',evidence=['S1'],reason='No external call exists')
                               for c in data['candidates']},requests=[])
                   if data['phase']=='verify' else dict(label='no_target',evidence=['S1'],location=[]))
            return dict(model='test',usage=dict(prompt_tokens=tokenizer.count(payload['messages']),completion_tokens=40),
                        choices=[dict(finish_reason='stop',message=dict(content=json.dumps(value)))])
        row=analyze(dict(id='synthetic',filename='contract.sol',source='contract V{uint public n;}',
            evidence=[],tool_runs=[],upstream_cost=dict(calls=0,usage=dict(input_tokens=0,output_tokens=0))),
            tokenizer,'test','http://unused',1000000,400000,labels={'SWC-107':'Reentrancy','no_target':'None'},
            max_output_tokens=4096,full_method=True,taxonomy_review=True,transport=transport)
        self.assertEqual(row['status'],'ok',row.get('reason'))
        self.assertEqual(phases,['verify','classify'])


if __name__=='__main__':
    unittest.main()
