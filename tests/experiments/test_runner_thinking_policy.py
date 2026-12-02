import copy
import unittest

from scripts.experiments import run_smartbugs_evidence as runner
from tests.experiments.test_smartbugs_evidence_runner import configuration, source_record, CountingTokenizer, LABELS
from tests.runtime.test_reasoning_truncation import run_responses, supported_response, REASONING_ONLY, MODEL, LABELS as CALL_LABELS
from tests.runtime.test_empty_final_recovery import replay, EMPTY_FINAL, final_answer


class RunnerThinkingPolicyTests(unittest.TestCase):
    def test_authenticated_empty_final_correction_can_disable_thinking(self):
        row, _ = replay([EMPTY_FINAL, final_answer], thinking_token_budget=2048)
        try:
            runner.validate_model_boundary(row, CALL_LABELS)
        except ValueError as error:
            self.fail('Authenticated empty-final recovery must pass boundary validation: '+str(error))
        runner.require_validated_evidence(row, MODEL)
        for mutation in ('no_prior_empty', 'wrong_group', 'wrong_reason', 'wrong_actual_budget'):
            changed = copy.deepcopy(row)
            if mutation == 'no_prior_empty':
                changed['ledger'][0]['response']['choices'][0]['message']['content'] = '{}'
            elif mutation == 'wrong_group':
                changed['ledger'][1]['group_index'] = 99
            elif mutation == 'wrong_reason':
                changed['ledger'][1]['recovery_reason'] = 'arbitrary_override'
            else:
                changed['ledger'][1]['thinking_token_budget'] = 1024
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                runner.validate_model_boundary(changed, CALL_LABELS)

    def config(self):
        return dict(configuration(), model_profile='qwen3.6-27b-fp8',
                    **dict(runner.MODEL_PROFILES['qwen3.6-27b-fp8'], thinking_token_budget=2048))

    def test_registered_profile_and_protocol_pin_native_budget(self):
        self.assertEqual(runner.MODEL_PROFILES['qwen3.6-27b-fp8'].get('thinking_token_budget'), 2048)
        config = self.config()
        runner.validate_config(config)
        self.assertEqual(runner.protocol(config)['thinking_token_budget'], 2048)
        for value in (None, 0, 8192, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                runner.validate_config(dict(config, thinking_token_budget=value))

    def test_runner_forwards_policy_to_preflight_and_initial_row(self):
        config = self.config()
        record = source_record()
        row = runner.call_evidence(record, LABELS, CountingTokenizer(), config, dry_run=True)
        self.assertEqual(row.get('thinking_token_budget'), 2048)
        self.assertEqual(row['request_plan'].get('answer_output_tokens'), 6144)
        self.assertEqual(runner.initial_row(record, LABELS, config).get('thinking_token_budget'), 2048)
        runner.validate_request_plan(row, config)
        self.assertNotIn('thinking_token_budget', runner.protocol(configuration()))

    def test_boundary_reconstructs_budget_and_rejects_request_or_ledger_drift(self):
        row, _ = run_responses([supported_response], thinking_token_budget=2048)
        runner.validate_model_boundary(row, CALL_LABELS)
        for location in ('row', 'ledger', 'hash'):
            changed = copy.deepcopy(row)
            if location == 'row':
                changed['thinking_token_budget'] = 1024
            elif location == 'ledger':
                changed['ledger'][0]['thinking_token_budget'] = 1024
            else:
                changed['ledger'][0]['request_sha256'] = 'bad'
            with self.subTest(location=location), self.assertRaises(ValueError):
                runner.validate_model_boundary(changed, CALL_LABELS)

    def test_preflight_rejects_changed_budget_even_if_messages_match(self):
        row, _ = run_responses([supported_response], thinking_token_budget=2048)
        proof = dict(row, packet_sha256=runner.digest(row['evidence_packet']),
                     messages_sha256=runner.digest(row['messages']))
        runner.require_matching_preflight(row, proof, proof['packet_sha256'])
        with self.assertRaisesRegex(RuntimeError, 'thinking_token_budget'):
            runner.require_matching_preflight(dict(row, thinking_token_budget=1024), proof, proof['packet_sha256'])

    def test_verified_exhaustion_is_terminal_coverage_loss_with_accounting(self):
        row, _ = run_responses([REASONING_ONLY, REASONING_ONLY], thinking_token_budget=2048)
        runner.require_validated_evidence(row, MODEL)
        self.assertEqual(row['reason'], 'output_truncated')
        self.assertEqual(row['calls'], 2)
        self.assertEqual(row['usage']['output_tokens'], 16384)
        for mutate in ('model', 'usage', 'unknown_finish'):
            changed = copy.deepcopy(row)
            response = changed['ledger'][0]['response']
            if mutate == 'model': response['model'] = 'wrong-model'
            elif mutate == 'usage': response['usage'].pop('completion_tokens')
            else: response['choices'][0]['finish_reason'] = 'content_filter'
            with self.subTest(mutate=mutate), self.assertRaises(RuntimeError):
                runner.require_validated_evidence(changed, MODEL)


if __name__ == '__main__': unittest.main()
