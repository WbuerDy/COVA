"""Unlocated reports must have a compilable honest-unknown branch."""
import json
import unittest

from contract_evidence.evidence.protocol import evidence_reasoning
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence,output_constraint
from scripts.experiments.run_smartbugs_evidence import validate_model_boundary
from tests.evidence.model.test_evidence_packet import record,LABELS
from tests.evidence.model.test_evidence_groups import Tokenizer


class ReportOnlyReasoningTests(unittest.TestCase):
    def test_native_report_only_request_runs_as_unknown_and_replays(self):
        import xgrammar as xgr
        item=record('contract C {}',[('SWC-104','missing_call')])
        packet=prepare_evidence(item,LABELS)['packet']
        value=dict(checks={'C1':dict(reviewed_operations=[],reviewed_guards=[],reviewed_state_writes=[],
            risk_observation='M1: reported operation is unlocated',risk_status='unknown',risk_evidence=[],
            protection_observation='Risk cannot be located',protection_status='not_applicable',protection_evidence=[],
            verdict='insufficient',evidence=[],reason='Reported operation is unlocated',
            missing=[dict(kind='dependency_source',evidence_id='M1',affects='risk')])})
        schema=evidence_reasoning.response_format(packet,LABELS)
        branches=schema['json_schema']['schema']['properties']['checks']['properties']['C1']['anyOf']
        for branch in branches:
            refs=branch['properties']['risk_evidence']
            self.assertLessEqual(refs['minItems'],refs['maxItems'],'Unreachable risk branch must not break native compilation')
        wire=output_constraint(schema,'compact_grammar')
        compiled=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(xgr.Grammar.from_ebnf(wire['structured_outputs']['grammar']))
        self.assertTrue(xgr.GrammarMatcher(compiled).accept_string(json.dumps(value,separators=(',',':'))))
        self.assertIsNone(evidence_reasoning.parse_checks(json.dumps(value),packet,LABELS)[1])
        tok=Tokenizer()
        def remote(base,payload,timeout):
            return dict(model='fixed14B',usage=dict(prompt_tokens=tok.count(payload['messages']),completion_tokens=100),
                choices=[dict(finish_reason='stop',message=dict(content=json.dumps(value)))])
        row=analyze_evidence(item,tok,'fixed14B','http://unused/v1',labels=LABELS,execution_steps=True,
            compact_output=True,reasoning_method='staged_evidence_v1',transport=remote,
            on_progress=lambda row:validate_model_boundary(row,LABELS,record=item))
        self.assertEqual((row['status'],row['calls'],row['reason']),('incomplete',1,'supplement_unavailable'))
        self.assertIsNone(row['prediction'])


if __name__=='__main__':unittest.main()
