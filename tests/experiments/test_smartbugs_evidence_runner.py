import copy
import hashlib
import importlib
import json
from pathlib import Path
import runpy
import shutil
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

try:
    runner = importlib.import_module('scripts.experiments.run_smartbugs_evidence')
except ModuleNotFoundError:
    runner = None


MODEL = 'Qwen2.5-14B-Instruct'
LABELS = {'SWC-104': 'Unchecked call', 'no_target': 'No target'}


SCOPES = {'SmartBugs-curated': (143, False), 'SolidiFI-benchmark': (350, False),
          'DAppSCAN': (59, True), 'ZKP_contract': (225, False)}


def configuration(dataset='SmartBugs-curated'):
    return dict(model=MODEL, mode='evidence_only', model_path='unused',
                api_base='http://127.0.0.1:8114/v1', context_window=98304,
                max_output_tokens=4096, total_budget=1048576, timeout=1200,
                temperature=1, server_seed=42, tokenizer_sha256='tokenizer',
                datasets=[dict(name=dataset, count=SCOPES[dataset][0], label_sets=SCOPES[dataset][1])],
                old_predictions_reused=False, smoke=True)


def records(dataset='SmartBugs-curated'):
    data = [dict(id=f'contract-{i}', source='contract C {}', filename='c.sol',
                 evidence=[], truth='SWC-104', upstream_cost=dict(
                     calls=0, usage=dict(input_tokens=0, output_tokens=0))) for i in range(SCOPES[dataset][0])]
    if SCOPES[dataset][1]:
        for row in data:
            row['truth_labels'] = ['SWC-104']
    return data


def result(record, *, prepared=False, empty=False, failed=False):
    row = runner.initial_row(record, LABELS, configuration())
    row.update(id=record['id'], status='prepared' if prepared else 'incomplete' if empty or failed else 'ok',
               reason='no_candidate_evidence' if empty else 'no_model_calls' if prepared else 'checked',
               prediction=None if prepared or empty or failed else dict(label='SWC-104'),
               planned_calls=0 if empty else 1, input_tokens=0 if empty else 100,
               calls=0 if prepared or empty else 1, ledger=[],
               evidence_packet={'candidates': [] if empty else [{}]}, messages=[],
               usage=dict(input_tokens=0, output_tokens=0), execution_state='terminal')
    if not prepared and not empty:
        row['ledger'] = [dict(input_tokens=100, output_limit=4096,
            usage=dict(input_tokens=100, output_tokens=10),
            response=dict(model=MODEL, usage=dict(prompt_tokens=100, completion_tokens=10),
                          choices=[dict(finish_reason='stop', message=dict(content='{}'))]))]
        row['usage'] = dict(input_tokens=100, output_tokens=10)
    return row


def preflight_proof(record, *, empty=False):
    row = result(record, prepared=True, empty=empty)
    return dict(row, packet_sha256=runner.digest(row['evidence_packet']),
                messages_sha256=runner.digest(row['messages']))


class CountingTokenizer:
    fingerprint = 'tokenizer'

    def count(self, messages):
        return len(json.dumps(messages))


def source_record():
    source = 'contract SOURCE_CANARY { function f(address to) public { to.call(""); } }'
    return dict(id='record-canary', source=source, filename='FILENAME_CANARY.sol',
        truth='TRUTH_CANARY', expected_label='EXPECTED_CANARY',
        upstream_cost=dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)),
        tool_runs=[dict(id='TOOL_RUN_CANARY', tool='slither', status='ok', supports=None, scope=None)],
        evidence=[dict(id='REPORT_CANARY', source='slither', tool_run_id='TOOL_RUN_CANARY',
            category='SWC-104', snapshot_id=hashlib.sha256(source.encode()).hexdigest(),
            quotes=['to.call("")'], description='PROSE_CANARY')])


class SmartBugsEvidenceRunnerTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(runner, 'The dedicated evidence-only runner must exist')

    def inputs(self, out, dataset='SmartBugs-curated'):
        data = records(dataset)
        runner.save(out/'inputs'/dataset/'records.json', data)
        runner.save(out/'inputs'/dataset/'labels.json', LABELS)
        return data

    def test_registered_27b_identity_rejects_wrong_model_path_port_and_service(self):
        config = dict(configuration(), model_profile='qwen3.6-27b-fp8',
            model='Qwen3.6-27B-FP8', model_path='/data/d2026dy/Workspaces/model/Qwen3.6-27B-FP8',
            api_base='http://127.0.0.1:8127/v1', max_output_tokens=8192, thinking_token_budget=2048)
        runner.validate_config(config)
        for changes in (dict(model=MODEL), dict(model_path='/wrong/27B'),
                        dict(api_base='http://127.0.0.1:8114/v1'),
                        dict(model_profile='unregistered'), dict(max_output_tokens=4096),
                        dict(max_output_tokens=16384)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                runner.validate_config(dict(config, **changes))
        argv = ['vllm', 'serve', config['model_path'], '--served-model-name', config['model'],
                '--host', '127.0.0.1', '--port', '8127', '--max-model-len', '98304', '--seed', '42',
                '--reasoning-parser', 'qwen3']
        service = dict(pid=101, start_ticks='123', argv=argv, base='http://127.0.0.1:8127',
                       model=config['model'], context_window=98304)
        runner.validate_config(dict(config, service=service))
        for changes in (dict(model=MODEL), dict(base='http://127.0.0.1:8114'),
                        dict(argv=[value.replace('8127', '8114') for value in argv]),
                        dict(argv=argv+['--served-model-name', MODEL])):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                runner.validate_config(dict(config, service=dict(service, **changes)))
        runner.validate_config(configuration())  # Historical configs have no profile field.
        legacy = dict(configuration(), model_profile='qwen2.5-14b',
                      model_path='/data/d2026dy/Workspaces/ELSA/.models/Qwen2.5-14B-Instruct')
        runner.validate_config(legacy)
        with self.assertRaises(ValueError):
            runner.validate_config(dict(legacy, max_output_tokens=8192))

    def test_default_freeze_rejects_14b_service_reuse_before_creating_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner.save(root/'old/config.json', dict(configuration(), python=sys.executable, service={}))
            with self.assertRaisesRegex(ValueError, 'service.pid|service-pid'):
                runner.freeze(root/'new', root/'baseline', root/'old', fresh_inputs=True)
            self.assertFalse((root/'new').exists())

    def test_cross_model_baseline_cannot_be_pinned_as_27b(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = records()
            self.baseline(root/'old', data)
            config = dict(configuration(), model='Qwen3.6-27B-FP8')
            with self.assertRaisesRegex(ValueError, 'mismatch: model'):
                runner.pin_comparator(root/'new', 'direct', root/'old', 'direct', data, LABELS, config)
            self.assertFalse((root/'new/comparators').exists())

    def test_new_freeze_uses_live_27b_identity_and_own_tokenizer_and_weights(self):
        from contract_evidence.evidence.runtime import evidence_inference
        from scripts.analysis import validate_evidence_controls as grammar_controls
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            baseline, metadata, service_metadata = root/'baseline', root/'old', root/'service'
            data = records()
            self.baseline(baseline, data)
            runner.save(metadata/'config.json', dict(configuration(), python=sys.executable,
                service=dict(pid=14, start_ticks='old', argv=['old-14b-server'])))
            for name, value in [('records', data[:6]), ('labels', LABELS), ('expected', {})]:
                runner.save(metadata/'controls'/f'{name}.json', value)
            model = root/'27B'; model.mkdir()
            (model/'weights.safetensors').write_bytes(b'weight-fixture')
            runner.save(model/'model.safetensors.index.json', dict(weight_map={'weight': 'weights.safetensors'}))
            runner.save(model/'config.json', dict(text_config=dict(vocab_size=248320)))
            weights = dict(model_path=str(model), all_verified=True, files=[dict(file='weights.safetensors',
                bytes=14, sha256=runner.sha256(model/'weights.safetensors'), matches_manifest=True)])
            runner.save(service_metadata/'weights-verification.json', weights)
            argv = ['vllm', 'serve', str(model), '--served-model-name', 'Qwen3.6-27B-FP8',
                    '--host', '127.0.0.1', '--port', '8127', '--max-model-len', '98304', '--seed', '42']
            identity = dict(pid=127, pgid=127, start_ticks='new', cmdline=argv)
            profile = dict(model='Qwen3.6-27B-FP8', model_path=str(model),
                           api_base='http://127.0.0.1:8127/v1', max_output_tokens=8192, timeout=1200)
            tokenizer = CountingTokenizer(); tokenizer.fingerprint = '27b-tokenizer'
            with patch.dict(runner.MODEL_PROFILES, {'qwen3.6-27b-fp8': profile}), \
                 patch('contract_evidence.runtime.budget.LocalTokenizer', return_value=tokenizer), \
                 patch.object(runner.owners, 'identity', return_value=identity), \
                 patch.object(runner.owners, 'adopt', return_value=identity), \
                 patch.object(grammar_controls, 'make_grammar_compiler', return_value=(MagicMock(),
                     dict(tokenizer_sha256='27b-tokenizer', vocab_size=248320))), \
                 patch.object(evidence_inference, '_request', side_effect=AssertionError('CPU-only freeze')):
                config = runner.freeze(root/'new', baseline, metadata, fresh_inputs=True,
                                       service_pid=127, service_metadata=service_metadata)
                self.assertEqual(config['model'], 'Qwen3.6-27B-FP8')
                self.assertEqual(config['model_path'], str(model))
                self.assertEqual(config['api_base'], 'http://127.0.0.1:8127/v1')
                self.assertEqual(config['tokenizer_sha256'], '27b-tokenizer')
                self.assertEqual(config['max_output_tokens'], 8192)
                self.assertEqual(config['context_window'], 98304)
                self.assertEqual(config['total_budget'], 1048576)
                self.assertEqual(config['timeout'], 1200)
                self.assertEqual(runner.read(root/'new/preflight/000000.json')['output_limit'], 8192)
                self.assertEqual(config['service']['pid'], 127)
                self.assertEqual(config['service']['argv'], argv)
                self.assertFalse((root/'new/comparators').exists())
                self.assertEqual(runner.read(root/'new/service_metadata/weights-verification.json'), weights)
                with patch.object(runner, 'CODE', root/'new/code_snapshot'):
                    runner.verify_frozen(root/'new', config)
                with self.assertRaisesRegex(ValueError, 'Comparator configuration mismatch: model'):
                    runner.freeze(root/'paired', baseline, metadata, service_pid=127,
                                  service_metadata=service_metadata)
                self.assertFalse((root/'paired').exists())
                (model/'weights.safetensors').write_bytes(b'changed-weight')
                with self.assertRaisesRegex(ValueError, 'artifact|hash'):
                    runner.freeze(root/'stale-weights', baseline, metadata, fresh_inputs=True,
                                  service_pid=127, service_metadata=service_metadata)
                self.assertFalse((root/'stale-weights').exists())
                runner.save(service_metadata/'weights-verification.json', dict(weights, model_path='14B'))
                with self.assertRaisesRegex(ValueError, 'weight verification'):
                    runner.freeze(root/'wrong-weights', baseline, metadata, fresh_inputs=True,
                                  service_pid=127, service_metadata=service_metadata)
                self.assertFalse((root/'wrong-weights').exists())

    def test_registered_dataset_scope_is_exact_and_truth_sets_are_validated(self):
        for dataset, (count, label_sets) in SCOPES.items():
            with self.subTest(dataset=dataset), tempfile.TemporaryDirectory() as directory:
                out, config = Path(directory), configuration(dataset)
                data = self.inputs(out, dataset)
                self.assertEqual(len(runner.load_inputs(out, config)[0]), count)
                for metadata in (dict(name=dataset, count=count-1, label_sets=label_sets),
                                 dict(name=dataset, count=count, label_sets=not label_sets),
                                 dict(name='unregistered', count=count, label_sets=label_sets)):
                    with self.assertRaises(ValueError):
                        runner.load_inputs(out, dict(config, datasets=[metadata]))
                for changed in (data[:-1], data[:-1]+[data[0]]):
                    runner.save(out/'inputs'/dataset/'records.json', changed)
                    with self.assertRaises(ValueError):
                        runner.load_inputs(out, config)
                if label_sets:
                    for values in (['SWC-104', 'no_target'], ['SWC-104', 'SWC-104'], [], ['unknown']):
                        changed = copy.deepcopy(data)
                        changed[0]['truth_labels'] = values
                        runner.save(out/'inputs'/dataset/'records.json', changed)
                        with self.assertRaises(ValueError):
                            runner.load_inputs(out, config)

    def test_dappscan_scores_authoritative_truth_sets_and_keeps_missing_denominator(self):
        data, config = records('DAppSCAN'), configuration('DAppSCAN')
        labels = dict(LABELS, **{'SWC-107': 'Reentrancy'})
        data[0]['truth_labels'] = ['SWC-104', 'SWC-107']
        direct, outputs = [result(row) for row in data], [result(data[0])]
        outputs[0]['prediction']['label'] = 'SWC-107'
        for row in direct + outputs:
            row['labels_sha256'] = runner.digest(labels)
        report = runner.build_comparison(data, labels, config, {'direct': direct}, outputs)
        self.assertEqual(report['dataset'], 'DAppSCAN')
        self.assertEqual(report['samples'], 59)
        self.assertNotIn('accuracy', report['evidence_only'])
        self.assertEqual(report['evidence_only']['set_hit_rate'], 1/59)
        self.assertEqual(report['evidence_only']['failures'], 58)
        self.assertEqual(report['evidence_only']['per_class']['SWC-107']['support'], 1)
        self.assertEqual(report['paired_direct']['both_correct'], 1)
        self.assertEqual(report['evidence_minus_direct'], 1/59-1)
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            runner.save(out/'runs/DAppSCAN/evidence_only/000000.json', outputs[0])
            runner.write_report(out, config, data, labels, {'direct': direct}, 'failed')
            text = (out/'report.txt').read_text()
            self.assertIn('Set hit rate', text)
            self.assertIn('59 samples', text)
            self.assertNotIn('Accuracy', text)

    def test_rejects_partial_other_dataset_and_duplicate_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            data = self.inputs(out)
            self.assertEqual(len(runner.load_inputs(out, configuration())[0]), 143)
            for bad in (data[:-1], data[:-1] + [data[0]]):
                runner.save(out/'inputs/SmartBugs-curated/records.json', bad)
                with self.assertRaisesRegex(ValueError, '143|unique'):
                    runner.load_inputs(out, configuration())
            self.inputs(out)
            config = configuration()
            config['datasets'].append(dict(name='other', count=1, label_sets=False))
            with self.assertRaisesRegex(ValueError, 'SmartBugs'):
                runner.load_inputs(out, config)

    def test_inference_input_removes_labels_old_outputs_and_arbitrary_metadata(self):
        record = dict(records()[0], prediction={'label': 'secret'}, truth_labels=['secret'],
                      expected_label='secret', dataset='secret', label_policy='secret')
        projected = runner.inference_input(record)
        self.assertEqual(set(projected), {'id', 'source', 'filename', 'evidence', 'upstream_cost', 'label_policy'})
        self.assertNotIn('secret', json.dumps(projected))
        record['upstream_cost']['calls'] = 1
        with self.assertRaisesRegex(ValueError, 'prior model'):
            runner.inference_input(record)

    def test_only_explicit_no_candidate_result_is_valid_without_model_usage(self):
        row = result(records()[0], empty=True)
        runner.require_validated_evidence(row, MODEL)
        for changes in (dict(reason='connection_failed'), dict(status='ok'), dict(calls=1),
                        dict(usage=None), dict(prediction={'label': 'no_target'}),
                        dict(ledger=[dict(usage=None)])):
            with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                runner.require_validated_evidence(dict(row, **changes), MODEL)

    def test_every_actual_response_must_have_valid_model_and_usage_metadata(self):
        row = result(records()[0], failed=True)
        runner.require_validated_evidence(row, MODEL)
        bad = copy.deepcopy(row['ledger'][0])
        bad['response']['model'] = 'another-model'
        row['ledger'].append(bad)
        row['calls'] = 2
        with self.assertRaisesRegex(RuntimeError, 'validated|metadata'):
            runner.require_validated_evidence(row, MODEL)

    def test_unexpected_exception_cannot_be_waived_by_known_response_accounting(self):
        row = result(records()[0], failed=True)
        row.update(reason='ValueError: unexpected extraction failure', exception_traceback='traceback')
        with self.assertRaisesRegex(RuntimeError, 'Unexpected|exception'):
            runner.require_validated_evidence(row, MODEL)

    def test_real_builder_request_is_source_free_and_pending_is_durable(self):
        from contract_evidence.evidence.runtime import evidence_inference
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'row.json'
            tokenizer = CountingTokenizer()
            record = source_record()
            payloads = []

            def remote(url, payload, timeout):
                pending = runner.read(path)
                self.assertEqual(pending['ledger'][-1]['status'], 'pending')
                self.assertIsNone(pending['usage'])
                self.assertNotIn('CANARY', json.dumps(payload))
                payloads.append(payload)
                packet = json.loads(payload['messages'][1]['content'])['evidence']
                candidate = packet['candidates'][0]
                evidence = candidate['evidence_ids'][:1]
                answer = dict(checks={candidate['id']: dict(evidence=evidence,
                    reason='Unchecked call return', verdict='supported', missing=[])},
                    prediction=dict(label='SWC-104', evidence=evidence, location=[candidate['id']]))
                return dict(model=MODEL, usage=dict(prompt_tokens=tokenizer.count(payload['messages']),
                    completion_tokens=70), choices=[dict(finish_reason='stop',
                    message=dict(content=json.dumps(answer)))])

            with patch.object(evidence_inference, '_request', side_effect=remote):
                row = runner.execute_once(path, record['id'], lambda callback:
                    runner.call_evidence(record, LABELS, tokenizer, configuration(), on_progress=callback),
                    runner.initial_row(record, LABELS, configuration()))
            runner.require_validated_evidence(row, MODEL)
            runner.validate_model_boundary(row, LABELS)
            self.assertEqual(row['status'], 'ok')
            self.assertEqual(len(payloads), 1)
            bad = copy.deepcopy(row)
            user = json.loads(bad['messages'][1]['content'])
            user['source'] = record['source']
            bad['messages'][1]['content'] = json.dumps(user)
            with self.assertRaisesRegex(ValueError, 'model-bound'):
                runner.validate_model_boundary(bad, LABELS)
            bad = dict(row, planned_calls=0, reason='no_candidate_evidence')
            with self.assertRaisesRegex(ValueError, 'candidate'):
                runner.validate_model_boundary(bad, LABELS)

    def test_changed_packet_stops_before_first_transport(self):
        from contract_evidence.evidence.runtime import evidence_inference
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            data = self.inputs(out)
            real = source_record()
            real.update(id=data[0]['id'], truth='SWC-104')
            data[0] = real
            runner.save(out/'inputs/SmartBugs-curated/records.json', data)
            proofs = {record['id']: dict(id=record['id'], packet_sha256='different-frozen-packet') for record in data}
            direct = [result(record) for record in data]
            transported = []

            def remote(*args):
                transported.append(args)
                raise TimeoutError('This request should never leave the runner')

            with patch.object(runner, 'verify_frozen'), patch.object(runner, 'load_preflight', return_value=proofs), patch.object(
                    runner, 'read_comparators', return_value={'direct': direct}), patch(
                    'contract_evidence.runtime.budget.LocalTokenizer', return_value=CountingTokenizer()), patch.object(
                    evidence_inference, '_request', side_effect=remote):
                with self.assertRaises(RuntimeError):
                    runner.worker(out, dict(configuration(), smoke=False))
            self.assertEqual(transported, [])

    def test_fixed_correction_feedback_passes_boundary_without_echoing_model_text(self):
        from contract_evidence.evidence.runtime import evidence_inference
        with tempfile.TemporaryDirectory() as directory:
            tokenizer, record, attempts = CountingTokenizer(), source_record(), []

            def remote(url, payload, timeout):
                self.assertNotIn('CANARY', json.dumps(payload))
                attempts.append(payload)
                data = json.loads(payload['messages'][1]['content'])
                candidate = data['evidence']['candidates'][0]
                refs = ['O1']
                check = dict(evidence=refs, verdict='supported', reason='Return value ignored',missing=[])
                if len(attempts) == 1:
                    check['reason'] = 'MODEL_CANARY_'*10
                answer = dict(checks={candidate['id']: check}, prediction=dict(label='SWC-104',
                    evidence=refs, location=[candidate['id']]))
                return dict(model=MODEL, usage=dict(prompt_tokens=tokenizer.count(payload['messages']),
                    completion_tokens=70), choices=[dict(finish_reason='stop',
                    message=dict(content=json.dumps(answer)))])

            with patch.object(evidence_inference, '_request', side_effect=remote):
                row = runner.execute_evidence(Path(directory)/'row.json', record, LABELS,
                                              tokenizer, configuration())
            self.assertEqual(row['status'], 'ok')
            self.assertEqual(len(attempts), 2)
            runner.require_validated_evidence(row, MODEL)
            runner.validate_model_boundary(row, LABELS)

    def test_semantically_wrong_controls_block_all_formal_calls_and_report_all_six(self):
        from contract_evidence.evidence.runtime import evidence_inference
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            data = self.inputs(out)
            controls = [dict(source_record(), id=f'control-{index}') for index in range(6)]
            runner.save(out/'controls/records.json', controls)
            runner.save(out/'controls/labels.json', LABELS)
            runner.save(out/'controls/expected.json', dict(cases=[dict(id=row['id'], status='ok',
                label='SWC-104') for row in controls]))
            proofs = {record['id']: preflight_proof(record) for record in data}
            actual_calls = []

            def remote(url, payload, timeout):
                actual_calls.append(payload)
                packet = json.loads(payload['messages'][1]['content'])['evidence']
                candidate = packet['candidates'][0]
                answer = dict(checks={candidate['id']: dict(evidence=['O1'], verdict='refuted',
                    reason='Return checked',missing=[])}, prediction=dict(label='no_target', evidence=['O1'], location=[]))
                return dict(model=MODEL, usage=dict(prompt_tokens=CountingTokenizer().count(payload['messages']),
                    completion_tokens=70), choices=[dict(finish_reason='stop',
                    message=dict(content=json.dumps(answer)))])

            with patch.object(runner, 'verify_frozen'), patch.object(runner, 'load_preflight', return_value=proofs), patch.object(
                    runner, 'read_comparators', return_value={'direct': [result(row) for row in data]}), patch(
                    'contract_evidence.runtime.budget.LocalTokenizer', return_value=CountingTokenizer()), patch.object(
                    evidence_inference, '_request', side_effect=remote):
                with self.assertRaisesRegex(RuntimeError, 'control_failure'):
                    runner.worker(out, configuration())
            report = runner.read(out/'controls/report.json')
            self.assertEqual(len(report['cases']), 6)
            self.assertTrue(all(not row['expected_match'] for row in report['cases']))
            self.assertEqual(len(actual_calls), 6)
            self.assertFalse((out/'runs').exists(), 'A failed control must prevent every formal execution')
            self.assertFalse((out/'controls/completed.json').exists())
            self.assertEqual(runner.read(out/'comparison.json')['evidence_only']['failures'], 143)

    def test_record_control_mismatches_keeps_errors_visible_but_never_waives_protocol(self):
        from contract_evidence.evidence.runtime import evidence_inference
        for mode in ('semantic_mismatch', 'invalid_json', 'unknown_usage'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                out = Path(directory)
                controls = [dict(source_record(), id=f'control-{i}') for i in range(6)]
                runner.save(out/'controls/records.json', controls)
                runner.save(out/'controls/labels.json', LABELS)
                runner.save(out/'controls/expected.json', dict(cases=[dict(
                    id=r['id'], status='ok', label='SWC-104') for r in controls]))
                calls = []

                def remote(url, payload, timeout):
                    calls.append(payload)
                    answer = dict(checks={'C1': dict(evidence=['O1'], verdict='refuted',
                        reason='Return checked',missing=[])}, prediction=dict(label='no_target',
                        evidence=['O1'], location=[]))
                    response = dict(model=MODEL, usage=dict(
                        prompt_tokens=CountingTokenizer().count(payload['messages']), completion_tokens=70),
                        choices=[dict(finish_reason='stop', message=dict(
                            content='{}' if mode == 'invalid_json' else json.dumps(answer)))])
                    if mode == 'unknown_usage': response.pop('usage')
                    return response

                config = dict(configuration(), control_semantic_policy='record_and_continue')
                with patch.object(evidence_inference, '_request', side_effect=remote):
                    if mode == 'semantic_mismatch':
                        runner.run_controls(out, config, CountingTokenizer(), lambda **kw: None)
                        completed = runner.read(out/'controls/completed.json')
                        self.assertFalse(completed['all_semantic_matches'])
                        self.assertEqual(len(completed['semantic_mismatch_ids']), 6)
                        self.assertEqual(len(calls), 6)
                        report = runner.read(out/'controls/report.json')
                        self.assertTrue(all(not r['expected_match'] for r in report['cases']))
                        self.assertEqual(report['ledger_cost']['calls'], 6)
                    else:
                        with self.assertRaises(RuntimeError):
                            runner.run_controls(out, config, CountingTokenizer(), lambda **kw: None)
                        self.assertFalse((out/'controls/completed.json').exists())
                        if mode == 'unknown_usage': self.assertEqual(len(calls), 1)

    def test_record_policy_rejects_empty_controls_and_unresolved_protocol_states(self):
        for reason in ('no_candidate_evidence', 'joint_correction_budget_exhausted', 'unresolved_evidence'):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as directory:
                out = Path(directory)
                controls = [dict(source_record(), id=f'control-{i}') for i in range(6)]
                runner.save(out/'controls/records.json', controls)
                runner.save(out/'controls/labels.json', LABELS)
                runner.save(out/'controls/expected.json', dict(cases=[dict(
                    id=r['id'], status='ok', label='SWC-104') for r in controls]))

                def output(path, record, *args):
                    row = result(record, empty=reason == 'no_candidate_evidence', failed=True)
                    row['reason'] = reason
                    row['checks'] = []
                    for entry in row['ledger']: entry['status'] = 'invalid_semantic_response'
                    return row

                with patch.object(runner, 'execute_evidence', side_effect=output), patch.object(
                        runner, 'validate_model_boundary', side_effect=lambda row, labels, **kwargs: runner.digest(row['evidence_packet'])):
                    with self.assertRaisesRegex(RuntimeError, 'control_protocol_failure'):
                        runner.run_controls(out, dict(configuration(), control_semantic_policy='record_and_continue'),
                                            CountingTokenizer(), lambda **kw: None)
                self.assertFalse((out/'controls/completed.json').exists())

    def test_controls_accept_valid_unresolved_supplements_but_not_protocol_exhaustion(self):
        accepted = ('unresolved_evidence', 'supplement_unavailable',
                    'supplement_no_new_facts', 'supplement_round_limit')
        for reason in (*accepted, 'joint_correction_budget_exhausted'):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as directory:
                out = Path(directory)
                controls = [dict(source_record(), id=f'control-{i}') for i in range(6)]
                runner.save(out/'controls/records.json', controls)
                runner.save(out/'controls/labels.json', LABELS)
                runner.save(out/'controls/expected.json', dict(cases=[dict(
                    id=r['id'], status='incomplete', label=None) for r in controls]))

                def output(path, record, *args):
                    row = result(record, failed=True)
                    row.update(reason=reason, checks=[dict(verdict='insufficient')])
                    row['ledger'][-1]['status'] = 'ok'
                    return row

                with patch.object(runner, 'execute_evidence', side_effect=output), patch.object(
                        runner, 'validate_model_boundary', return_value='validated'):
                    if reason in accepted:
                        runner.run_controls(out, configuration(), CountingTokenizer(), lambda **kw: None)
                        self.assertTrue(runner.read(out/'controls/completed.json')['all_semantic_matches'])
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'control_protocol_failure'):
                            runner.run_controls(out, configuration(), CountingTokenizer(), lambda **kw: None)
                        self.assertFalse((out/'controls/completed.json').exists())

    def test_failed_last_preflight_never_starts_formal_inference(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            data = self.inputs(out)
            seen = []

            def analyze(record, labels, tokenizer, config, dry_run=False, on_progress=None):
                seen.append((record['id'], dry_run))
                row = result(record, prepared=True)
                if record['id'] == 'contract-142':
                    row['status'] = 'incomplete'
                    row['reason'] = 'does_not_fit'
                return row

            with patch.object(runner, 'call_evidence', side_effect=analyze), patch.object(
                    runner, 'validate_model_boundary', side_effect=lambda row, labels, **kwargs: runner.digest(row['evidence_packet'])):
                with self.assertRaisesRegex(RuntimeError, 'preflight'):
                    runner.preflight(out, configuration(), data, LABELS, MagicMock(fingerprint='tokenizer'))
            self.assertEqual(len(seen), 143)
            self.assertTrue(all(dry for _, dry in seen))
            self.assertFalse((out/'preflight/completed.json').exists())
            self.assertFalse((out/'runs').exists())

    def test_preflight_accepts_empty_candidates_but_requires_all_143_proofs(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            data = self.inputs(out)
            with patch.object(runner, 'call_evidence', side_effect=lambda record, *a, **kw:
                    result(record, prepared=True, empty=record['id'] == 'contract-0')), patch.object(
                    runner, 'validate_model_boundary', side_effect=lambda row, labels, **kwargs: runner.digest(row['evidence_packet'])):
                runner.preflight(out, configuration(), data, LABELS, MagicMock(fingerprint='tokenizer'))
            proof = runner.load_preflight(out, configuration(), data, LABELS)
            self.assertEqual(len(proof), 143)
            self.assertEqual(proof['contract-0']['planned_calls'], 0)
            (out/'preflight/000142.json').unlink()
            with self.assertRaisesRegex(ValueError, 'complete|143'):
                runner.load_preflight(out, configuration(), data, LABELS)

    def test_pending_unknown_usage_stops_worker_without_retry_and_reports_all_143(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            data = self.inputs(out)
            proofs = {record['id']: preflight_proof(record) for record in data}
            seen = []

            def analyze(record, labels, tokenizer, config, dry_run=False, on_progress=None):
                seen.append(record['id'])
                row = result(record)
                row.update(status='incomplete', prediction=None, usage=None)
                row['ledger'][0].update(status='pending', usage=None, response=None)
                on_progress(row)
                durable = runner.read(out/'runs/SmartBugs-curated/evidence_only/000000.json')
                self.assertIsNone(durable['ledger'][0]['usage'])
                raise TimeoutError('unknown transport outcome')

            config = dict(configuration(), smoke=False)
            direct = [result(record) for record in data]
            with patch.object(runner, 'verify_frozen'), patch.object(runner, 'load_preflight', return_value=proofs), patch.object(
                    runner, 'read_comparators', return_value={'direct': direct}), patch.object(
                    runner, 'call_evidence', side_effect=analyze), patch.object(
                    runner, 'validate_model_boundary', side_effect=lambda row, labels, **kwargs: runner.digest(row['evidence_packet'])), patch(
                    'contract_evidence.runtime.budget.LocalTokenizer', return_value=MagicMock(fingerprint='tokenizer')):
                with self.assertRaisesRegex(RuntimeError, 'Unknown usage'):
                    runner.worker(out, config)
            self.assertEqual(seen, ['contract-0'])
            report = runner.read(out/'comparison.json')
            self.assertEqual(report['samples'], 143)
            self.assertEqual(report['evidence_only']['failures'], 143)
            self.assertEqual(report['evidence_only']['ledger_cost']['unknown_usage_calls'], 1)
            self.assertIsNone(report['evidence_only']['ledger_cost']['total_tokens'])
            self.assertTrue((out/'runs/SmartBugs-curated/evidence_only/000000.started').exists())
            self.assertIn('143', (out/'report.txt').read_text())

    def test_zero_candidate_worker_row_stays_in_denominator_and_does_not_stop_queue(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            data = self.inputs(out)
            proofs = {record['id']: preflight_proof(record, empty=record['id'] == 'contract-0') for record in data}
            direct = [result(record) for record in data]
            with patch.object(runner, 'verify_frozen'), patch.object(runner, 'load_preflight', return_value=proofs), patch.object(
                    runner, 'read_comparators', return_value={'direct': direct}), patch.object(
                    runner, 'call_evidence', side_effect=lambda record, *a, **kw:
                        result(record, empty=record['id'] == 'contract-0')), patch.object(
                    runner, 'validate_model_boundary', side_effect=lambda row, labels, **kwargs: runner.digest(row['evidence_packet'])), patch(
                    'contract_evidence.runtime.budget.LocalTokenizer', return_value=MagicMock(fingerprint='tokenizer')):
                runner.worker(out, dict(configuration(), smoke=False))
            report = runner.read(out/'comparison.json')
            self.assertEqual(report['evidence_only']['samples'], 143)
            self.assertEqual(report['evidence_only']['failures'], 1)
            self.assertEqual(report['evidence_only']['no_candidate_evidence_samples'], 1)
            self.assertEqual(report['evidence_only']['inference_coverage']['validated_response_samples'], 142)
            self.assertEqual(report['paired_direct']['direct_only'], 1)
            self.assertEqual(report['evidence_only']['ledger_cost']['known_tokens'], 15620)
            self.assertEqual(runner.read(out/'worker-progress.json')['finished'], 143)

    def test_report_includes_failed_missing_and_old_implementation_separately(self):
        data = records()
        direct = [result(record) for record in data]
        outputs = [result(data[0]), result(data[1], empty=True), result(data[2], failed=True)]
        report = runner.build_comparison(data, LABELS, configuration(), {'direct': direct,
            'old_source_plus_evidence': direct}, outputs, state='failed')
        self.assertEqual(report['samples'], 143)
        self.assertEqual(report['evidence_only']['failures'], 142)
        self.assertEqual(report['evidence_only']['statuses']['missing'], 140)
        self.assertEqual(report['evidence_only']['per_class']['SWC-104']['support'], 143)
        self.assertEqual(report['paired_direct'], dict(samples=143, both_correct=1,
            direct_only=142, evidence_only=0, both_incorrect=0))
        self.assertIn('old_source_plus_evidence', report)

    def baseline(self, out, data, dataset='SmartBugs-curated'):
        config = dict(configuration(dataset), phase='direct')
        runner.save(out/'config.json', config)
        runner.save(out/'inputs'/dataset/'records.json', data)
        runner.save(out/'inputs'/dataset/'labels.json', LABELS)
        runner.save(out/'direct-completed.json', {'samples': len(data)})
        for index, record in enumerate(data):
            runner.save(out/'runs'/dataset/'direct'/f'{index:06}.json', dict(result(record), mode='direct'))
        protected = ['config.json', f'inputs/{dataset}/records.json', f'inputs/{dataset}/labels.json']
        runner.save(out/'freeze.json', dict(files={name: hashlib.sha256((out/name).read_bytes()).hexdigest()
                                                 for name in protected}))

    def test_baseline_pin_checks_whole_input_identity_and_freezes_each_row(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old, new = root/'old', root/'new'
            data = self.inputs(new)
            self.baseline(old, data)
            runner.pin_comparator(new, 'direct', old, 'direct', data, LABELS, configuration())
            pinned = runner.read(new/'comparators/direct/manifest.json')
            self.assertEqual(len(pinned['rows']), 143)
            runner.read_comparators(new, configuration(), data, LABELS)
            path = new/'comparators/direct/rows/000000.json'
            changed = runner.read(path)
            changed['prediction'] = None
            runner.save(path, changed)
            with self.assertRaisesRegex(ValueError, 'changed|hash'):
                runner.read_comparators(new, configuration(), data, LABELS)

    def test_baseline_rejects_different_truth_even_when_source_hash_matches(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old, new = root/'old', root/'new'
            data = self.inputs(new)
            changed = copy.deepcopy(data)
            changed[0]['truth'] = 'no_target'
            self.baseline(old, changed)
            with self.assertRaisesRegex(ValueError, 'input|identity'):
                runner.pin_comparator(new, 'direct', old, 'direct', data, LABELS, configuration())

    def test_baseline_rejects_rows_from_another_method(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = self.inputs(root/'new')
            self.baseline(root/'old', data)
            path = root/'old/runs/SmartBugs-curated/direct/000000.json'
            runner.save(path, dict(runner.read(path), mode='evidence_only'))
            with self.assertRaisesRegex(ValueError, 'direct|method'):
                runner.pin_comparator(root/'new', 'direct', root/'old', 'direct', data, LABELS, configuration())

    def test_cpu_freeze_is_complete_verifiable_and_never_uses_transport(self):
        from contract_evidence.evidence.runtime import evidence_inference
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            baseline, old_full, out = root/'baseline', root/'old-full', root/'new'
            data = records()
            model = root/'model'
            model.mkdir()
            (model/'config.json').write_text('{}')
            service = dict(pid=101, start_ticks='123', argv=['fake-server', '--seed', '42'],
                base='http://127.0.0.1:8114', model=MODEL, context_window=98304)
            for source, arm in ((baseline, 'direct'), (old_full, 'full')):
                self.baseline(source, data)
                config = dict(configuration(), model_path=str(model), python=sys.executable,
                              service=service, phase=arm)
                runner.save(source/'config.json', config)
                frozen = runner.read(source/'freeze.json')
                frozen['files']['config.json'] = hashlib.sha256((source/'config.json').read_bytes()).hexdigest()
                runner.save(source/'freeze.json', frozen)
                if arm == 'full':
                    shutil.copytree(source/'runs/SmartBugs-curated/direct', source/'runs/SmartBugs-curated/full')
            runner.save(old_full/'server-config.json', dict(argv=service['argv']))
            runner.save(old_full/'server-launch.json', dict(argv=service['argv'], pid=101))
            runner.save(old_full/'server-identity.json', dict(identity=dict(pid=101, start_ticks='123')))
            runner.save(old_full/'weights-verification.json', dict(all_verified=True))
            runner.save(old_full/'controls/records.json', data[:6])
            runner.save(old_full/'controls/labels.json', LABELS)
            runner.save(old_full/'controls/expected.json', dict(cases=[dict(id=row['id'],
                status='incomplete', label=None) for row in data[:6]]))
            with patch('contract_evidence.runtime.budget.LocalTokenizer', return_value=CountingTokenizer()), patch.object(
                    evidence_inference, '_request', side_effect=AssertionError('CPU freeze called transport')):
                config = runner.freeze(out, baseline, old_full, model_profile=None)
            manifest = runner.read(out/'freeze.json')
            self.assertEqual(manifest['samples'], 143)
            self.assertEqual(len(runner.read(out/'comparators/direct/manifest.json')['rows']), 143)
            self.assertEqual(len(list((out/'controls/preflight').glob('*.json'))), 6)
            fixture=out/'code_snapshot/tests/fixtures/legacy_v4_supplement.json'
            self.assertTrue(fixture.is_file(), 'Frozen replay tests need their immutable JSON fixture')
            self.assertEqual(json.loads(fixture.read_text())['row']['protocol_version'],4)
            self.assertFalse((out/'runs').exists())
            try:
                runpy.run_path(str(out/'code_snapshot/tests/experiments/test_v6_supervisor.py'))
            except StopIteration:
                self.fail('Frozen tests cannot load their historical ownership fixture')
            with patch.object(runner, 'CODE', out/'code_snapshot'):
                runner.verify_frozen(out, config)
                self.assertEqual(len(runner.load_preflight(out, config, data, LABELS)), 143)
                (out/'inputs/SmartBugs-curated/labels.json').write_text('{}')
                with self.assertRaisesRegex(ValueError, 'Frozen artifact changed'):
                    runner.verify_frozen(out, config)
            with self.assertRaises(FileExistsError):
                runner.freeze(out, baseline, old_full, model_profile=None)

    def test_other_dataset_freeze_does_not_require_old_full_output_rows(self):
        from contract_evidence.evidence.runtime import evidence_inference
        for dataset in ('SolidiFI-benchmark', 'DAppSCAN', 'ZKP_contract'):
            with self.subTest(dataset=dataset), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                baseline, metadata, out = root/'baseline', root/'metadata', root/'new'
                data = records(dataset)
                model = root/'model'
                model.mkdir()
                (model/'config.json').write_text('{}')
                service = dict(pid=101, start_ticks='123', argv=['fake-server', '--seed', '42'],
                    base='http://127.0.0.1:8114', model=MODEL, context_window=98304)
                self.baseline(baseline, data, dataset)
                config = dict(configuration(dataset), model_path=str(model), python=sys.executable,
                              service=service, phase='direct')
                runner.save(baseline/'config.json', config)
                frozen = runner.read(baseline/'freeze.json')
                frozen['files']['config.json'] = hashlib.sha256((baseline/'config.json').read_bytes()).hexdigest()
                runner.save(baseline/'freeze.json', frozen)
                runner.save(metadata/'config.json', dict(config, phase='full'))
                runner.save(metadata/'server-config.json', dict(argv=service['argv']))
                runner.save(metadata/'server-launch.json', dict(argv=service['argv'], pid=101))
                runner.save(metadata/'server-identity.json', dict(identity=dict(pid=101, start_ticks='123')))
                runner.save(metadata/'weights-verification.json', dict(all_verified=True))
                runner.save(metadata/'controls/records.json', records()[:6])
                runner.save(metadata/'controls/labels.json', LABELS)
                runner.save(metadata/'controls/expected.json', dict(cases=[dict(id=row['id'],
                    status='incomplete', label=None) for row in records()[:6]]))
                with patch('contract_evidence.runtime.budget.LocalTokenizer', return_value=CountingTokenizer()), patch.object(
                        evidence_inference, '_request', side_effect=AssertionError('CPU freeze called transport')):
                    frozen_config = runner.freeze(out, baseline, metadata, dataset=dataset, include_old_full=False,
                                                  record_control_mismatches=True, model_profile=None)
                self.assertEqual(frozen_config['datasets'], config['datasets'])
                self.assertEqual(frozen_config['control_semantic_policy'], 'record_and_continue')
                self.assertFalse((out/'comparators/old_source_plus_evidence').exists())
                self.assertEqual(set(runner.read_comparators(out, frozen_config, data, LABELS)), {'direct'})
                self.assertEqual(runner.read(out/'freeze.json')['samples'], SCOPES[dataset][0])
                with patch.object(runner, 'CODE', out/'code_snapshot'):
                    runner.verify_frozen(out, frozen_config)
                    proofs = runner.load_preflight(out, frozen_config, data, LABELS)
                    self.assertEqual(len(proofs), SCOPES[dataset][0])
                    proof_path = out/'preflight/000000.json'
                    changed = runner.read(proof_path)
                    changed.update(reason='evidence_request_exceeds_context', status='incomplete')
                    runner.save(proof_path, changed)
                    with self.assertRaises(ValueError):
                        runner.load_preflight(out, frozen_config, data, LABELS)

    def test_fresh_input_freeze_uses_legacy_material_at_temperature_one_without_prediction_reuse(self):
        from contract_evidence.evidence.runtime import evidence_inference
        from scripts.analysis import validate_evidence_controls as grammar_controls
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            baseline, metadata, out = root/'baseline', root/'metadata', root/'new'
            data = records()
            data[0] = dict(source_record(), id=data[0]['id'], truth='SWC-104')
            data[0]['evidence'] = [dict(data[0]['evidence'][0], id=f'question-{i}') for i in range(9)]
            model = root/'model'; model.mkdir(); (model/'config.json').write_text('{}')
            service = dict(pid=101, start_ticks='123', argv=['fake-server', '--seed', '42'],
                base='http://127.0.0.1:8114', model=MODEL, context_window=98304)
            config = dict(configuration(), temperature=0, model_path=str(model), python=sys.executable,
                          service=service, phase='full')
            runner.save(baseline/'config.json', config)
            runner.save(baseline/'inputs/SmartBugs-curated/records.json', data)
            runner.save(baseline/'inputs/SmartBugs-curated/labels.json', LABELS)
            protected = ['config.json', 'inputs/SmartBugs-curated/records.json', 'inputs/SmartBugs-curated/labels.json']
            runner.save(baseline/'freeze.json', dict(files={p: runner.sha256(baseline/p) for p in protected}))
            runner.save(metadata/'config.json', config)
            runner.save(metadata/'server-config.json', dict(argv=service['argv']))
            runner.save(metadata/'server-launch.json', dict(argv=service['argv'], pid=101))
            runner.save(metadata/'server-identity.json', dict(identity=dict(pid=101, start_ticks='123')))
            runner.save(metadata/'weights-verification.json', dict(all_verified=True))
            runner.save(metadata/'controls/records.json', data[:6])
            runner.save(metadata/'controls/labels.json', LABELS)
            runner.save(metadata/'controls/expected.json', dict(cases=[dict(id=r['id'], status='incomplete', label=None) for r in data[:6]]))
            compiler = MagicMock()
            compiler_info = dict(tokenizer_sha256='tokenizer', vocab_size=152064, xgrammar_version='test')
            with patch('contract_evidence.runtime.budget.LocalTokenizer', return_value=CountingTokenizer()), \
                    patch.object(grammar_controls, 'make_grammar_compiler', return_value=(compiler, compiler_info)), \
                    patch.object(evidence_inference, '_request', side_effect=AssertionError('offline only')):
                prepared = runner.freeze(out, baseline, metadata, fresh_inputs=True, model_profile=None)
            backend_path = out/'backend-preflight.json'
            self.assertTrue(backend_path.is_file(), 'Fresh preparation must compile every planned grammar')
            backend = runner.read(backend_path)
            self.assertEqual(backend['status'], 'passed')
            self.assertEqual(backend['model_calls'], 0)
            self.assertEqual(backend['compiler'], compiler_info)
            self.assertEqual(set(backend['records']), {r['id'] for r in data})
            self.assertEqual(set(backend['controls']), {r['id'] for r in data[:6]})
            groups = backend['records'][data[0]['id']]
            self.assertGreater(len(groups), 1)
            self.assertEqual(compiler.compile_grammar.call_count, 2 * len(groups))
            self.assertEqual([p['phase'] for p in groups], ['group'] * len(groups))
            self.assertEqual([p['group_index'] for p in groups], list(range(len(groups))))
            self.assertEqual(runner.read(out/'freeze.json')['files']['backend-preflight.json'], runner.sha256(backend_path))
            self.assertEqual(prepared['temperature'], 1)
            self.assertTrue(prepared['fresh_inputs_only'])
            self.assertFalse((out/'comparators').exists())
            self.assertFalse((out/'runs').exists())
            self.assertEqual(runner.read_comparators(out, prepared, data, LABELS), {})
            self.assertEqual(runner.read(out/'preflight/000000.json')['temperature'], 1)
            _, detection_labels = runner.load_inputs(out, prepared)
            with patch.object(runner, 'CODE', out/'code_snapshot'):
                runner.verify_frozen(out, prepared)
                self.assertEqual(len(runner.load_preflight(out, prepared, data, detection_labels)), 143)
            comparison = runner.build_comparison(data, LABELS, prepared, {}, [], state='prepared')
            self.assertEqual(comparison['evidence_only']['samples'], 143)
            self.assertNotIn('direct', comparison)
            runner.write_report(out, prepared, data, LABELS, {}, 'prepared')
            self.assertEqual(runner.read(out/'static-source-provenance.json')['predictions_copied'], False)
            from scripts.experiments import run_three_way_experiment as three_way
            driver = three_way.evidence_driver(out)
            self.assertEqual(Path(driver.__file__), out/'code_snapshot/scripts/experiments/run_smartbugs_evidence.py')
            self.assertEqual(runner.read(out/'progress.json')['state'], 'prepared')
            for phase, results in [('records', [ValueError('backend rejects grammar')]),
                                   ('controls', [None] * len(groups) + [ValueError('backend rejects grammar')])]:
                failed_out = root/('failed-'+phase)
                failing_compiler = MagicMock()
                failing_compiler.compile_grammar.side_effect = results
                with patch('contract_evidence.runtime.budget.LocalTokenizer', return_value=CountingTokenizer()), \
                        patch.object(grammar_controls, 'make_grammar_compiler', return_value=(failing_compiler, compiler_info)), \
                        patch.object(evidence_inference, '_request', side_effect=AssertionError('offline only')), \
                        self.assertRaisesRegex(ValueError, 'grammar_incompatible'):
                    runner.freeze(failed_out, baseline, metadata, fresh_inputs=True, model_profile=None)
                failed = runner.read(failed_out/'backend-preflight.json')
                self.assertEqual((failed['status'], failed['failed_phase'], failed['failed_id']),
                                 ('failed', phase, data[0]['id']))
                self.assertFalse((failed_out/'freeze.json').exists())
                self.assertFalse((failed_out/'progress.json').exists())

    def test_deterministic_capacity_preflight_is_zero_call_and_runtime_requires_exact_proof(self):
        from contract_evidence.evidence.runtime import evidence_inference
        for reason in ('joint_output_capacity_exceeded', 'evidence_request_exceeds_context',
                       'evidence_request_exceeds_budget'):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as directory:
                out, config = Path(directory), configuration('DAppSCAN')
                data = self.inputs(out, 'DAppSCAN')
                record = source_record()
                record.update(id=data[0]['id'], truth='SWC-104', truth_labels=['SWC-104'])
                data[0] = record
                runner.save(out/'inputs/DAppSCAN/records.json', data)
                # The real builder supplies the packet/envelope and deterministic token checks.
                tokenizer = CountingTokenizer()
                if reason == 'evidence_request_exceeds_context':
                    tokenizer.count = lambda messages: 98304
                elif reason == 'evidence_request_exceeds_budget':
                    config = dict(config, total_budget=4096)
                else:
                    config = dict(config, max_output_tokens=1)
                with patch.object(runner, 'validate_config'), patch.object(evidence_inference, '_request',
                        side_effect=AssertionError('A deterministic skip must never call the model')):
                    runner.preflight(out, config, data, LABELS, tokenizer)
                    proofs = runner.load_preflight(out, config, data, LABELS)
                    self.assertEqual(len(proofs), 59)
                    proof = proofs[record['id']]
                    self.assertEqual(proof['reason'], reason)
                    row = runner.execute_evidence(out/'actual.json', record, LABELS, tokenizer, config, proof)
                    runner.require_validated_evidence(row, MODEL, proof=proof)
                    self.assertEqual(row['status'], 'incomplete')
                    self.assertEqual(row['calls'], 0)
                    self.assertEqual(row['usage'], {'input_tokens': 0, 'output_tokens': 0})
                    for changes in (dict(reason='unexpected_exception'), dict(calls=1), dict(usage=None),
                                    dict(status='ok'), dict(prediction={'label': 'SWC-104'})):
                        with self.assertRaises(RuntimeError):
                            runner.require_validated_evidence(dict(row, **changes), MODEL, proof=proof)
                    bad_proof = dict(proof, reason='no_candidate_evidence')
                    with self.assertRaises(RuntimeError):
                        runner.require_validated_evidence(row, MODEL, proof=bad_proof)
                    with self.assertRaises(RuntimeError):
                        runner.require_validated_evidence(row, MODEL)
                    with self.assertRaises(RuntimeError):
                        runner.require_validated_evidence(row, MODEL, proof=dict(proof, packet_sha256='changed'))

    def test_capacity_worker_retains_all_dappscan_rows_with_zero_transport(self):
        from contract_evidence.evidence.runtime import evidence_inference
        with tempfile.TemporaryDirectory() as directory:
            out, config = Path(directory), dict(configuration('DAppSCAN'), smoke=False)
            data = self.inputs(out, 'DAppSCAN')
            data[0] = dict(source_record(), id=data[0]['id'], truth='SWC-104', truth_labels=['SWC-104'])
            runner.save(out/'inputs/DAppSCAN/records.json', data)
            tokenizer = CountingTokenizer()
            tokenizer.count = lambda messages: 98304
            with patch.object(evidence_inference, '_request', side_effect=AssertionError('Unexpected model call')):
                runner.preflight(out, config, data, LABELS, tokenizer)
                with patch.object(runner, 'verify_frozen'), patch.object(runner, 'read_comparators',
                        return_value={'direct': [result(record) for record in data]}), patch(
                        'contract_evidence.runtime.budget.LocalTokenizer', return_value=tokenizer):
                    runner.worker(out, config)
            report = runner.read(out/'comparison.json')
            self.assertEqual(report['evidence_only']['samples'], 59)
            self.assertEqual(report['evidence_only']['failures'], 59)
            self.assertEqual(report['evidence_only']['set_hit_rate'], 0)
            self.assertEqual(report['evidence_only']['ledger_cost'], dict(calls=0, known_tokens=0,
                                                                       unknown_usage_calls=0, total_tokens=0))
            self.assertEqual(report['evidence_only']['zero_call_reasons'],
                {'evidence_request_exceeds_context': 1, 'no_candidate_evidence': 58})
            self.assertEqual(runner.read(out/'worker-progress.json')['finished'], 59)
            self.assertEqual(len(list((out/'runs/DAppSCAN/evidence_only').glob('*.json'))), 59)

    def test_preflight_extraction_exception_never_becomes_an_accepted_skip(self):
        with tempfile.TemporaryDirectory() as directory:
            out, config = Path(directory), configuration('DAppSCAN')
            data = self.inputs(out, 'DAppSCAN')
            with patch.object(runner, 'call_evidence', side_effect=ValueError('bad extraction metadata')):
                with self.assertRaisesRegex(ValueError, 'bad extraction metadata'):
                    runner.preflight(out, config, data, LABELS, CountingTokenizer())
            self.assertFalse((out/'preflight/completed.json').exists())

    def test_supervisor_never_cleans_up_shared_model_after_success(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            runner.save(out/'worker-progress.json', dict(state='completed', finished=143, total=143))
            service = dict(pid=10, start_ticks='1', pgid=10, cmdline=['model'])
            child = MagicMock(pid=20, returncode=0)
            child.poll.return_value = 0
            with patch.object(runner, 'verify_frozen'), patch.object(runner.owners, 'adopt', return_value=service), patch.object(
                    runner.owners, 'identity', return_value=dict(service, pid=20, pgid=20)), patch.object(
                    runner.subprocess, 'Popen', return_value=child), patch.object(runner.signal, 'signal'), patch.object(
                    runner.owners, 'stop_owned') as stop:
                runner.supervise(out, dict(configuration(), python='unused', service={}))
            stop.assert_not_called()
            self.assertTrue(runner.read(out/'lifecycle.json')['model_retained_for_inspection'])
            with patch.object(runner, 'verify_frozen'), self.assertRaises(FileExistsError):
                runner.supervise(out, dict(configuration(), python='unused', service={}))

    def test_supervisor_failure_reports_pending_usage_without_touching_shared_service(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            data = self.inputs(out)
            pending = result(data[0])
            pending.update(status='incomplete', prediction=None, execution_state='running', usage=None)
            pending['ledger'][0].update(status='pending', response=None, usage=None)
            runner.save(out/'runs/SmartBugs-curated/evidence_only/000000.json', pending)
            runner.save(out/'worker-progress.json', dict(state='running', finished=0, total=143))
            service = dict(pid=10, start_ticks='1', pgid=10, cmdline=['model'])
            child = MagicMock(pid=20, returncode=9)
            child.poll.return_value = 9
            with patch.object(runner, 'verify_frozen'), patch.object(runner.owners, 'adopt', return_value=service), patch.object(
                    runner.owners, 'identity', return_value=dict(service, pid=20, pgid=20)), patch.object(
                    runner.subprocess, 'Popen', return_value=child), patch.object(runner.signal, 'signal'), patch.object(
                    runner, 'read_comparators', return_value={'direct': [result(row) for row in data]}), patch.object(
                    runner.owners, 'stop_owned') as stop:
                with self.assertRaisesRegex(RuntimeError, 'no automatic retry'):
                    runner.supervise(out, dict(configuration(), python='unused', service={}))
            stop.assert_not_called()
            self.assertTrue((out/'comparison.json').exists(), 'Supervisor failure must publish full-denominator report')
            report = runner.read(out/'comparison.json')
            self.assertEqual(report['samples'], 143)
            self.assertEqual(report['evidence_only']['ledger_cost']['unknown_usage_calls'], 1)
            self.assertTrue(runner.read(out/'lifecycle.json')['model_retained_for_inspection'])


if __name__ == '__main__':
    unittest.main()
