"""Bounded proposal behavior; only the heavyweight model call is substituted."""
import copy
import importlib
import json
import unittest

from contract_evidence.learning.neural_anchor_schema import freeze_query, anchor_messages
from contract_evidence.runtime.neural_anchor_inference import BASE_REVISION, sha256
from contract_evidence.source.atomic_spans import policy_metadata
from contract_evidence.collection.neural_target_groups import canonical_target_group_id
from tests.learning.test_neural_anchor_schema import query
from tests.runtime.test_neural_anchor_inference import CharacterTokenizer

try:
    runtime = importlib.import_module('contract_evidence.runtime.neural_proposal_inference')
except ModuleNotFoundError:
    runtime = None

IDENTITY = dict(base_revision=BASE_REVISION, adapter_sha256=None, run_id='new')
NULL = '{"swc_id":null,"ast_node_id":null}'


def wire(q, ident=12, *, identity=None, swc='SWC-107'):
    return dict(query_id=q['id'], query_sha256=q['query_sha256'],
                model_identity=identity or IDENTITY,
                raw_response=NULL if ident is None else json.dumps(dict(swc_id=swc, ast_node_id=ident), separators=(',', ':')))


def multi_query(description='native'):
    q = query()
    q['description'] = description
    q['allowed_swc_ids'] = ['SWC-107', 'SWC-104']
    q['allowed_nodes'] = []
    q['bindings'] = {}
    for ident in (12, 13, 20, 30, 40, 50, 60):
        context = ident == 50
        q['allowed_nodes'].append(dict(ast_node_id=ident, kind='VariableDeclaration' if context else 'FunctionCall',
            code='x.call("")', sink_kind='external_call', context_only=context))
        q['bindings'][str(ident)] = dict(file=q['file'], snapshot_id=q['snapshot_id'], start=ident, end=ident + 2,
            kind='VariableDeclaration' if context else 'FunctionCall', function_ast_id=2, graph_node_id='n' + str(ident))
    return freeze_query(q)


def seal(value):
    return dict(value, integrity_sha256=sha256({k: v for k, v in value.items() if k != 'integrity_sha256'}))


def sidecar(queries):
    entries = {}
    for q in queries:
        nodes = {}
        for node in q['allowed_nodes']:
            ident = node['ast_node_id']
            binding = q['bindings'][str(ident)]
            normalized = {k: binding[k] for k in ('file', 'snapshot_id', 'start', 'end', 'kind', 'function_ast_id')}
            normalized['ast_node_id'] = ident
            eligible = ident not in (50, 60)
            boundary_id = 12 if ident == 13 else ident
            member_bindings = [b for key, b in q['bindings'].items() if int(key) == boundary_id or (boundary_id == 12 and key == '13')]
            boundary = dict(boundary_ast_id=boundary_id, boundary_kind='ExpressionStatement', start=min(b['start'] for b in member_bindings),
                end=max(b['end'] for b in member_bindings), function_ast_id=2,
                file=q['file'], snapshot_id=q['snapshot_id'], quote_sha256='a' * 64) if eligible else None
            nodes[str(ident)] = dict(eligible=eligible, group_id=canonical_target_group_id(boundary) if eligible else None,
                reason=None if eligible else ('context_only' if ident == 50 else 'unsupported'),
                source_ast_binding=normalized, boundary=boundary)
        entries[q['id']] = seal(dict(schema='neural-target-groups-v1', query_id=q['id'], query_sha256=q['query_sha256'],
            file=q['file'], snapshot_id=q['snapshot_id'], coordinate_mode='equivalent', compiler_binding_sha256='b' * 64,
            policy=policy_metadata(), nodes=nodes))
    return seal(dict(schema='neural-target-sidecar-v1', queries=entries, audit={}))


class ProposalInferenceTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(runtime, 'bounded proposal runtime is not implemented')
        self.q = multi_query()
        self.groups = sidecar([self.q])

    def infer(self, *, queries=None, target_groups=None, **kwargs):
        return runtime.infer_candidate_proposals(queries or [self.q], CharacterTokenizer(), None, IDENTITY,
            target_groups=self.groups if target_groups is None else target_groups, max_length=20000, **kwargs)

    def valid(self, result, *, queries=None, groups=None, budget=3, **kwargs):
        validation = runtime.validate_proposal_inventory(queries or [self.q], result,
            target_groups=self.groups if groups is None else groups, max_new_proposals=budget, **kwargs)
        self.assertTrue(validation['valid'], validation['issues'])
        return validation

    def test_preserves_primary_wire_and_masks_entire_atomic_group_across_swcs(self):
        original = wire(self.q, identity=dict(IDENTITY, run_id='old'))
        primary = dict(predictions=[original], rejected=[], prompts=[], events=[])
        choices = {1: 20, 2: 30, 3: 40}
        def generate(batch):
            for row in batch:
                self.assertEqual(row['query'], self.q)
                self.assertEqual(row['input_ids'], CharacterTokenizer().apply_chat_template(anchor_messages(self.q)))
                for ident in (12, 13, 50, 60):
                    for swc in ('SWC-107', 'SWC-104'):
                        self.assertEqual(row['trie'].allowed(CharacterTokenizer().encode(wire(self.q, ident, swc=swc)['raw_response'])), [])
            return [wire(self.q, choices[row['round_index']])['raw_response'] for row in batch]
        result = self.infer(primary_artifact=primary, generate_batch=generate)
        self.assertEqual(result['predictions'], [original] + [wire(self.q, i) for i in (20, 30, 40)])
        self.assertEqual([r['index'] for r in result['outcomes'][0]['rounds']], [0, 1, 2, 3])
        self.assertEqual(result['outcomes'][0]['terminal_reason'], 'budget')
        self.valid(result, primary_artifact=primary)

    def test_primary_subset_reuse_generates_new_page_round_zero(self):
        page = multi_query('new page')
        groups = sidecar([self.q, page])
        original = wire(self.q, 50, identity=dict(IDENTITY, run_id='old'))
        primary = dict(predictions=[original], rejected=[])
        result = self.infer(queries=[self.q, page], target_groups=groups, primary_artifact=primary,
            primary_query_ids=[self.q['id']], max_new_proposals=0,
            generate_batch=lambda batch: [wire(row['query'], 20)['raw_response'] for row in batch])
        self.assertEqual(result['predictions'], [original, wire(page, 20)])
        self.valid(result, queries=[self.q, page], groups=groups, budget=0,
            primary_artifact=primary, primary_query_ids=[self.q['id']])

    def test_valid_context_and_unsupported_primaries_remain_verbatim(self):
        for ident in (50, 60):
            with self.subTest(ident=ident):
                original = wire(self.q, ident)
                primary = dict(predictions=[original], rejected=[])
                result = self.infer(primary_artifact=primary, max_new_proposals=1,
                    generate_batch=lambda batch: [wire(self.q, 12)['raw_response']])
                self.assertEqual(result['predictions'][0], original)
                self.assertEqual(len(result['predictions']), 2)
                self.valid(result, budget=1, primary_artifact=primary)

    def test_primary_null_is_kept_and_additional_null_is_only_audit(self):
        for ident in (None, 12):
            with self.subTest(primary=ident):
                original = wire(self.q, ident)
                primary = dict(predictions=[original], rejected=[])
                result = self.infer(primary_artifact=primary, generate_batch=lambda batch: [NULL])
                self.assertEqual(result['predictions'], [original])
                rounds = result['outcomes'][0]['rounds']
                self.assertEqual(len(rounds), 1 if ident is None else 2)
                self.assertEqual(rounds[-1]['status'], 'abstained')
                self.assertEqual(result['outcomes'][0]['terminal_reason'], 'abstained')
                self.valid(result, primary_artifact=primary)

    def test_missing_or_tampered_sidecars_keep_primary_and_block_only_extras(self):
        primary = dict(predictions=[wire(self.q)], rejected=[])
        bad = copy.deepcopy(self.groups)
        bad['queries'][self.q['id']]['nodes']['20']['group_id'] = 'forged'
        for groups in ({}, bad):
            with self.subTest(groups=bool(groups)):
                result = self.infer(target_groups=groups, primary_artifact=primary,
                    generate_batch=lambda batch: self.fail('bad sidecar must not generate extras'))
                self.assertEqual(result['predictions'], primary['predictions'])
                self.assertEqual(result['outcomes'][0]['terminal_reason'], 'sidecar_invalid')
                self.valid(result, groups=groups, primary_artifact=primary)

    def test_exhaustion_has_terminal_reason_without_invented_round(self):
        single = query()
        groups = sidecar([single])
        primary = dict(predictions=[wire(single)], rejected=[])
        result = self.infer(queries=[single], target_groups=groups, primary_artifact=primary,
            generate_batch=lambda batch: self.fail('all actual groups exhausted'))
        self.assertEqual(len(result['outcomes'][0]['rounds']), 1)
        self.assertEqual(result['outcomes'][0]['terminal_reason'], 'exhausted')
        self.valid(result, queries=[single], groups=groups, primary_artifact=primary)

    def test_invalid_primary_inventory_is_rejected_before_any_generation(self):
        valid = wire(self.q)
        cases = [dict(predictions=[], rejected=[]), dict(predictions=[valid, valid], rejected=[]),
            dict(predictions=[dict(valid, query_sha256='x')], rejected=[]),
            dict(predictions=[wire(self.q, identity=dict(IDENTITY, adapter_sha256='a' * 64))], rejected=[])]
        for primary in cases:
            with self.subTest(primary=primary), self.assertRaises(ValueError):
                self.infer(primary_artifact=primary, generate_batch=lambda batch: self.fail('invalid primary'))

    def test_excluded_response_is_rejection_and_does_not_remove_primary(self):
        primary = dict(predictions=[wire(self.q)], rejected=[])
        result = self.infer(primary_artifact=primary, generate_batch=lambda batch: [wire(self.q, 13)['raw_response']])
        self.assertEqual(result['predictions'], primary['predictions'])
        self.assertEqual(len(result['rejected']), 1)
        self.assertIn('excluded', result['rejected'][0]['reason'])
        self.valid(result, primary_artifact=primary)

    def test_oom_split_and_singleton_failure_preserve_complete_inventory(self):
        queries = [multi_query(str(i)) for i in range(3)]
        groups = sidecar(queries)
        def generate(batch):
            if len(batch) > 1:
                raise RuntimeError('CUDA out of memory')
            row = batch[0]
            if row['round_index'] == 1 and row['query']['description'] == '1':
                raise RuntimeError('CUDA out of memory')
            return [wire(row['query'], 12 if row['round_index'] == 0 else 20)['raw_response']]
        result = self.infer(queries=queries, target_groups=groups, batch_size=3, max_new_proposals=1, generate_batch=generate)
        self.assertEqual(len(result['predictions']), 5)
        self.assertEqual(len(result['rejected']), 1)
        self.assertEqual(len(result['outcomes']), 3)
        self.valid(result, queries=queries, groups=groups, budget=1)

    def test_validator_rejects_orphans_duplicate_groups_unknown_queries_and_round_gaps(self):
        result = self.infer(max_new_proposals=1,
            generate_batch=lambda batch: [wire(row['query'], 12 if row['round_index'] == 0 else 20)['raw_response'] for row in batch])
        corruptions = []
        bad = copy.deepcopy(result); bad['predictions'].append(wire(self.q, 30)); corruptions.append(bad)
        bad = copy.deepcopy(result); bad['predictions'][1] = wire(self.q, 13); corruptions.append(bad)
        bad = copy.deepcopy(result); bad['predictions'][0]['query_id'] = 'unknown'; corruptions.append(bad)
        bad = copy.deepcopy(result); bad['outcomes'][0]['rounds'][1]['index'] = 2; corruptions.append(bad)
        bad = copy.deepcopy(result); bad['predictions'][1]['model_identity']['adapter_sha256'] = 'c' * 64; corruptions.append(bad)
        for bad in corruptions:
            with self.subTest(bad=bad):
                validation = runtime.validate_proposal_inventory([self.q], bad, target_groups=self.groups, max_new_proposals=1)
                self.assertFalse(validation['valid'], validation)

    def test_budget_type_and_bounds_fail_before_generation(self):
        for budget in (-1, 4, True, 1.5):
            with self.subTest(budget=budget), self.assertRaises(ValueError):
                self.infer(max_new_proposals=budget)

    def test_prompt_binding_mismatch_rejects_reuse_even_with_zero_budget(self):
        primary = dict(predictions=[wire(self.q)], rejected=[], prompts=[dict(
            query_id=self.q['id'], prompt_sha256='f' * 64, prompt_tokens=12)])
        with self.assertRaisesRegex(ValueError, 'prompt'):
            self.infer(primary_artifact=primary, max_new_proposals=0)

    def test_tokenization_is_lazy_for_active_batches_and_once_per_query(self):
        queries = [multi_query(str(i)) for i in range(7)]
        class MappingTokenizer(CharacterTokenizer):
            prompts = 0
            def apply_chat_template(self, messages, tokenize=True, add_generation_prompt=True, return_dict=True):
                self.prompts += 1
                ids = super().apply_chat_template(messages, tokenize, add_generation_prompt)
                return dict(input_ids=ids) if return_dict else ids
        tokenizer = MappingTokenizer()
        generated = []
        def generate(batch):
            if not generated:
                self.assertEqual(tokenizer.prompts, 2, 'later query prompts must stay unprepared')
            generated.extend(row['query']['id'] for row in batch)
            return [wire(row['query'], (12, 20, 30, 40)[row['round_index']])['raw_response'] for row in batch]
        result = runtime.infer_candidate_proposals(queries, tokenizer, None, IDENTITY,
            target_groups=sidecar(queries), batch_size=2, max_length=20000, generate_batch=generate)
        self.assertEqual(tokenizer.prompts, 7)
        self.assertEqual(len(result['predictions']), 28)
        self.valid(result, queries=queries, groups=sidecar(queries))

    def test_overlength_failure_is_complete_and_preserves_reused_primary(self):
        primary = dict(predictions=[wire(self.q)], rejected=[])
        result = runtime.infer_candidate_proposals([self.q], CharacterTokenizer(), None, IDENTITY,
            target_groups=self.groups, primary_artifact=primary, max_length=2,
            generate_batch=lambda batch: self.fail('no truncated generation'))
        self.assertEqual(result['predictions'], primary['predictions'])
        self.assertEqual(result['outcomes'][0]['terminal_reason'], 'overlength')
        self.assertEqual(result['outcomes'][0]['rounds'][1]['rejection_index'], 0)
        self.valid(result, primary_artifact=primary)

    def test_validator_catches_resealed_group_spoof_and_ineligible_extra(self):
        result = self.infer(max_new_proposals=1,
            generate_batch=lambda batch: [wire(row['query'], 12 if row['round_index'] == 0 else 20)['raw_response'] for row in batch])
        bad = copy.deepcopy(self.groups)
        entry = bad['queries'][self.q['id']]
        entry['nodes']['20']['group_id'] = 'atomic-group:' + 'c' * 64
        bad['queries'][self.q['id']] = seal(entry)
        bad = seal(bad)
        validation = runtime.validate_proposal_inventory([self.q], result, target_groups=bad, max_new_proposals=1)
        self.assertFalse(validation['valid'])
        for ident in (50, 60):
            changed = copy.deepcopy(result)
            changed['predictions'][1] = wire(self.q, ident)
            self.assertFalse(runtime.validate_proposal_inventory([self.q], changed,
                target_groups=self.groups, max_new_proposals=1)['valid'])

    def test_collector_sidecar_drives_runtime_without_a_second_group_convention(self):
        from tests.collection.test_semantic_alignment import compiled, report
        from contract_evidence.collection.candidates import align_candidates
        from contract_evidence.collection.neural_candidates import build_neural_queries
        from contract_evidence.collection.neural_target_groups import build_neural_target_sidecar
        source = 'pragma solidity ^0.4.26; contract C { function f(address a) public { a.call(); a.transfer(1); } }'
        record = compiled(source, [report(source, 'u', category='unknown', quote='a.call()')])
        aligned = align_candidates(record)
        queries = build_neural_queries(record, aligned)['queries']
        groups = build_neural_target_sidecar(record, aligned, queries)
        def generate(batch):
            return [wire(row['query'], row['eligible_ast_ids'][0])['raw_response'] for row in batch]
        result = self.infer(queries=queries, target_groups=groups, generate_batch=generate)
        self.assertTrue(any(out['terminal_reason'] == 'exhausted' for out in result['outcomes']))
        self.valid(result, queries=queries, groups=groups)

    def test_external_scorer_keeps_top1_and_set_recall_separate_with_unrepresented_denominator(self):
        self.assertTrue(hasattr(runtime, 'score_candidate_proposals'), 'external bounded-proposal scorer is missing')
        groups = self.groups['queries'][self.q['id']]['nodes']
        group12, group20 = groups['12']['group_id'], groups['20']['group_id']
        result = self.infer(max_new_proposals=1,
            generate_batch=lambda batch: [wire(row['query'], 12 if row['round_index'] == 0 else 20,
                swc='SWC-107' if row['round_index'] == 0 else 'SWC-104')['raw_response'] for row in batch])
        positives = [dict(target=dict(swc_id='SWC-107', ast_node_id=20), atomic_group_id=group20, finding_ids=['f'])]
        rows = [dict(query=self.q, source_sha256='source', group_id='public-group',
            positive_targets=positives,
            required_positive_targets=[dict(source_sha256='source', finding_id='f', swc_id='SWC-107', atomic_group_id=group20),
                dict(source_sha256='source', finding_id='f', swc_id='SWC-107', atomic_group_id='atomic-group:unrepresented')])]
        metrics = runtime.score_candidate_proposals(rows, result, target_groups=self.groups)
        self.assertEqual(metrics['top1']['examples'], 1)
        self.assertEqual(metrics['top1']['pointer_correct'], 0)
        self.assertEqual(metrics['set']['supported_positive_targets'], 2)
        self.assertEqual(metrics['set']['atomic_targets_hit'], 1)
        self.assertEqual(metrics['set']['category_compatible_atomic_targets_hit'], 0)
        self.assertEqual(metrics['set']['atomic_recall'], 0.5)
        self.assertEqual(metrics['cost']['nonnull_proposals'], 2)
        self.assertEqual(metrics['cost']['extra_proposals'], 1)
        self.assertNotEqual(group12, group20)

    def test_external_scorer_deduplicates_source_finding_groups_without_cross_source_credit(self):
        self.assertTrue(hasattr(runtime, 'score_candidate_proposals'), 'external bounded-proposal scorer is missing')
        second = multi_query('other source')
        groups = sidecar([self.q, second])
        target_group = groups['queries'][self.q['id']]['nodes']['12']['group_id']
        artifact = self.infer(queries=[self.q, second], target_groups=groups, max_new_proposals=0,
            generate_batch=lambda batch: [wire(row['query'], 12 if row['query']['id'] == self.q['id'] else None)['raw_response'] for row in batch])
        positive = dict(target=dict(swc_id='SWC-107', ast_node_id=12), atomic_group_id=target_group, finding_ids=['finding'])
        rows = [dict(query=self.q, source_sha256='A', positive_targets=[positive, positive]),
                dict(query=second, source_sha256='B', positive_targets=[positive])]
        metrics = runtime.score_candidate_proposals(rows, artifact, target_groups=groups)
        self.assertEqual(metrics['set']['supported_positive_targets'], 2)
        self.assertEqual(metrics['set']['atomic_targets_hit'], 1)
        self.assertEqual(metrics['set']['category_compatible_atomic_targets_hit'], 1)
        self.assertEqual(metrics['top1']['pair_correct'], 1)
        self.assertEqual(metrics['top1']['examples'], 2)

    def test_denominator_only_external_rows_do_not_manufacture_top1_examples(self):
        artifact = self.infer(max_new_proposals=0, generate_batch=lambda batch: [wire(self.q)['raw_response']])
        group = self.groups['queries'][self.q['id']]['nodes']['12']['group_id']
        rows = [dict(query=self.q, source_sha256='A', target=dict(swc_id='SWC-107', ast_node_id=12)),
                dict(query=None, source_sha256='B', required_positive_targets=[dict(
                    finding_id='unrepresented', atomic_group_id=group, swc_id='SWC-107')])]
        metrics = runtime.score_candidate_proposals(rows, artifact, target_groups=self.groups)
        self.assertEqual(metrics['top1']['examples'], 1)
        self.assertEqual(metrics['top1']['pair_correct'], 1)
        self.assertEqual(metrics['set']['supported_positive_targets'], 2)
        self.assertEqual(metrics['set']['category_compatible_atomic_recall'], .5)

    def test_validator_returns_issues_for_malformed_fields_instead_of_crashing(self):
        result = self.infer(max_new_proposals=0, generate_batch=lambda batch: [wire(self.q)['raw_response']])
        bad = copy.deepcopy(result)
        bad['outcomes'][0]['query_id'] = []
        try:
            validation = runtime.validate_proposal_inventory([self.q], bad, target_groups=self.groups, max_new_proposals=0)
        except Exception as exc:
            self.fail('validator crashed instead of returning issues: ' + repr(exc))
        self.assertFalse(validation['valid'])

    def test_validator_rejects_tampered_frozen_query_even_when_primary_rejected(self):
        changed = copy.deepcopy(self.q)
        changed['description'] = 'tampered'
        artifact = dict(schema='neural-proposals-v1', predictions=[], rejected=[dict(
            query_id=changed['id'], query_sha256=changed['query_sha256'], reason='some error')],
            outcomes=[dict(query_id=changed['id'], query_sha256=changed['query_sha256'],
                rounds=[dict(index=0, status='rejected', reused=False, rejection_index=0)], terminal_reason='rejected')],
            prompts=[], events=[])
        self.assertFalse(runtime.validate_proposal_inventory([changed], artifact,
            target_groups=self.groups, max_new_proposals=0)['valid'])

    def test_validator_rejects_failure_reason_relabeling(self):
        result = self.infer(max_new_proposals=0, generate_batch=lambda batch: ['malformed'])
        result['outcomes'][0]['terminal_reason'] = 'generation_error'
        self.assertFalse(runtime.validate_proposal_inventory([self.q], result,
            target_groups=self.groups, max_new_proposals=0)['valid'])

    def test_validator_rejects_extra_attempts_without_a_valid_source_mask(self):
        artifact = self.infer(max_new_proposals=1,
            generate_batch=lambda batch: [wire(self.q)['raw_response'] if row['round_index'] == 0 else 'malformed' for row in batch])
        self.assertFalse(runtime.validate_proposal_inventory([self.q], artifact,
            target_groups={}, max_new_proposals=1)['valid'])

    def test_reused_primary_rejection_and_later_failure_retain_complete_prior_rounds(self):
        page = multi_query('page with later failure')
        groups = sidecar([self.q, page])
        original = dict(query_id=self.q['id'], query_sha256=self.q['query_sha256'], reason='historical failure', raw_response='bad old text')
        primary = dict(predictions=[], rejected=[original])
        def generate(batch):
            if batch[0]['round_index'] == 2:
                raise RuntimeError('later round failed')
            return [wire(page, 12 if row['round_index'] == 0 else 20)['raw_response'] for row in batch]
        result = self.infer(queries=[self.q, page], target_groups=groups, primary_artifact=primary,
            primary_query_ids=[self.q['id']], generate_batch=generate)
        self.assertEqual(result['rejected'][0], original)
        self.assertEqual(result['predictions'], [wire(page, 12), wire(page, 20)])
        self.assertEqual([o['terminal_reason'] for o in result['outcomes']], ['primary_rejected', 'generation_error'])
        self.valid(result, queries=[self.q, page], groups=groups, primary_artifact=primary, primary_query_ids=[self.q['id']])

    def test_validator_binds_reused_prompt_record_to_historical_artifact(self):
        tokens = CharacterTokenizer().apply_chat_template(anchor_messages(self.q))
        prompt = dict(query_id=self.q['id'], prompt_sha256=sha256(tokens), prompt_tokens=len(tokens))
        primary = dict(predictions=[wire(self.q)], rejected=[], prompts=[prompt])
        result = self.infer(primary_artifact=primary, max_new_proposals=0)
        result['prompts'][0]['prompt_sha256'] = 'c' * 64
        self.assertFalse(runtime.validate_proposal_inventory([self.q], result, target_groups=self.groups,
            max_new_proposals=0, primary_artifact=primary)['valid'])

    def test_disabled_extra_rounds_do_not_require_prompt_tokenization(self):
        class UnavailableTokenizer(CharacterTokenizer):
            def apply_chat_template(self, *args, **kwargs):
                raise RuntimeError('tokenizer unavailable')
        primary = dict(predictions=[wire(self.q)], rejected=[])
        try:
            artifact = runtime.infer_candidate_proposals([self.q], UnavailableTokenizer(), None, IDENTITY,
                target_groups={}, primary_artifact=primary)
        except Exception as exc:
            self.fail('missing sidecar should preserve primary without tokenization: ' + repr(exc))
        self.assertEqual(artifact['predictions'], primary['predictions'])
        self.assertEqual(artifact['outcomes'][0]['terminal_reason'], 'sidecar_invalid')

    def test_round_preparation_runtime_error_retains_inventory(self):
        class FailingTokenizer(CharacterTokenizer):
            def encode(self, text, add_special_tokens=False):
                if text.startswith('{'):
                    raise RuntimeError('response tokenization failed')
                return super().encode(text, add_special_tokens)
        try:
            artifact = runtime.infer_candidate_proposals([self.q], FailingTokenizer(), None, IDENTITY,
                target_groups=self.groups, max_length=20000)
        except Exception as exc:
            self.fail('round preparation failure lost inventory: ' + repr(exc))
        self.assertEqual(len(artifact['outcomes']), 1)
        self.assertEqual(len(artifact['rejected']), 1)
        self.valid(artifact)

    def test_continuation_prompt_failure_records_one_failed_round_and_retains_primary(self):
        class UnavailableTokenizer(CharacterTokenizer):
            def apply_chat_template(self, *args, **kwargs):
                raise RuntimeError('tokenizer unavailable')
        primary = dict(predictions=[wire(self.q)], rejected=[])
        artifact = runtime.infer_candidate_proposals([self.q], UnavailableTokenizer(), None, IDENTITY,
            target_groups=self.groups, primary_artifact=primary)
        self.assertEqual(artifact['predictions'], primary['predictions'])
        self.assertEqual(len(artifact['outcomes'][0]['rounds']), 2)
        self.assertEqual(len(artifact['rejected']), 1)
        self.assertEqual(artifact['outcomes'][0]['rounds'][1]['status'], 'rejected')
        self.valid(artifact, primary_artifact=primary)

    @unittest.skipUnless(importlib.util.find_spec('torch'), 'CPU torch environment required')
    def test_actual_generator_uses_padded_prompt_width_and_eos_after_short_null(self):
        import torch
        first, second = multi_query('short'), multi_query('longer prompt than the first query')
        class Tokenizer(CharacterTokenizer):
            pad_token_id = 1
            def decode(self, ids, skip_special_tokens=True):
                return ''.join(chr(i - 1) for i in ids if i not in (0, 1))
        tok = Tokenizer()
        test = self
        class ConstrainedCPUModel:
            device = 'cpu'
            def generate(self, *, input_ids, attention_mask, do_sample, num_beams, max_new_tokens,
                    pad_token_id, eos_token_id, prefix_allowed_tokens_fn, use_cache):
                test.assertFalse(do_sample)
                test.assertEqual(num_beams, 1)
                test.assertEqual((pad_token_id, eos_token_id), (1, 0))
                test.assertTrue(use_cache)
                width = input_ids.shape[1]
                masks = attention_mask.tolist()
                test.assertTrue(any(0 in mask for mask in masks))
                targets = [tok.encode(NULL) + [0], tok.encode(wire(second, 12)['raw_response']) + [0]]
                rows = input_ids.tolist()
                for offset in range(max(map(len, targets))):
                    for batch_id, target in enumerate(targets):
                        allowed = prefix_allowed_tokens_fn(batch_id, torch.tensor(rows[batch_id]))
                        token = target[offset] if offset < len(target) else 1
                        if token == 1:
                            test.assertEqual(allowed, [0])
                        else:
                            test.assertIn(token, allowed)
                        rows[batch_id].append(token)
                test.assertGreaterEqual(max_new_tokens, max(map(len, targets)))
                test.assertEqual(len(rows[0]), width + max(map(len, targets)))
                return torch.tensor(rows)
        groups = sidecar([first, second])
        result = runtime.infer_candidate_proposals([first, second], tok, ConstrainedCPUModel(), IDENTITY,
            target_groups=groups, max_new_proposals=0, batch_size=2, max_length=20000)
        self.assertEqual(result['predictions'], [wire(first, None), wire(second, 12)])
        self.valid(result, queries=[first, second], groups=groups, budget=0)


if __name__ == '__main__':
    unittest.main()
