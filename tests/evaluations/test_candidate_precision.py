"""Precision claims require complete, independent, source-scoped judgments."""
import copy
import hashlib
import importlib
import unittest


def _sha(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


SOURCE_SCOPE = dict(compilation_id=_sha('solc+settings+complete-input'), files={
    'Main.sol': _sha('main source'), 'Lib.sol': _sha('dependency source')})


def candidate(identifier='a', **changes):
    value = dict(id=identifier, source_scope=copy.deepcopy(SOURCE_SCOPE),
        file='Main.sol', snapshot_id=SOURCE_SCOPE['files']['Main.sol'],
        atomic_span=dict(start=30, end=51), swc_id='SWC-107', ast_node_id=12,
        provenance=dict(query_id='page-1', tool='model', raw_response='raw'))
    value.update(changes)
    return value


def judgment(identifier='a', label='TP', **changes):
    value = dict(candidate_id=identifier, label=label, source_scope=copy.deepcopy(SOURCE_SCOPE))
    value.update(changes)
    return value


class PrecisionApiMixin:
    def api(self):
        try:
            return importlib.import_module('contract_evidence.evaluations.candidate_precision')
        except ModuleNotFoundError as error:
            if error.name == 'contract_evidence.evaluations.candidate_precision':
                self.fail('candidate precision evaluation API is not implemented')
            raise


class CandidatePrecisionTests(PrecisionApiMixin, unittest.TestCase):
    def test_missing_judgment_is_unknown_not_a_negative(self):
        result = self.api().scoped_precision([candidate()], [])
        self.assertEqual((result['TP'], result['FP'], result['U']), (0, 0, 1))
        self.assertFalse(result['available'])
        self.assertIsNone(result['precision'])
        self.assertEqual(result['bounds'], dict(lower=0.0, upper=1.0))

    def test_partial_judgments_only_report_judged_precision_and_bounds(self):
        values = [candidate('a'), candidate('b', atomic_span=dict(start=60, end=70)),
                  candidate('c', atomic_span=dict(start=80, end=90))]
        result = self.api().scoped_precision(values, [judgment('a'), judgment('b', 'FP')])
        self.assertEqual((result['TP'], result['FP'], result['U']), (1, 1, 1))
        self.assertFalse(result['available'])
        self.assertIsNone(result['precision'])
        self.assertEqual(result['judged_only'], dict(TP=1, FP=1, count=2, precision=0.5))
        self.assertEqual(result['bounds'], dict(lower=1/3, upper=2/3))

    def test_complete_judgments_allow_measured_scoped_precision(self):
        values = [candidate('a'), candidate('b', swc_id='SWC-104')]
        result = self.api().scoped_precision(values, [judgment('a'), judgment('b', 'FP')])
        self.assertTrue(result['available'])
        self.assertEqual(result['precision'], 0.5)
        self.assertEqual(result['bounds'], dict(lower=0.5, upper=0.5))

    def test_empty_predictions_have_no_precision(self):
        result = self.api().scoped_precision([], [])
        self.assertFalse(result['available'])
        self.assertIsNone(result['precision'])
        self.assertIsNone(result['judged_only']['precision'])
        self.assertEqual(result['bounds'], dict(lower=None, upper=None))

    def test_pages_nested_ast_variants_and_tool_attachments_count_once(self):
        values = [candidate('page-1'), candidate('page-2', ast_node_id=13,
            provenance=dict(query_id='page-2', tool='model', raw_response='variant')),
            candidate('native-tool', ast_node_id=14, provenance=dict(tool='mythril'))]
        frozen = copy.deepcopy(values)
        result = self.api().scoped_precision(values, [judgment('page-2')])
        self.assertEqual((result['TP'], result['FP'], result['U']), (1, 0, 0))
        self.assertEqual(result['counts']['input_candidates'], 3)
        self.assertEqual(result['counts']['quality_units'], 1)
        unit = result['quality_units'][0]
        self.assertEqual(unit['candidate_ids'], ['native-tool', 'page-1', 'page-2'])
        self.assertEqual(sorted(p['id'] for p in unit['provenance']), unit['candidate_ids'])
        self.assertEqual(values, frozen)
        self.assertEqual(unit['provenance'], sorted(values, key=lambda v: v['id']))

    def test_distinct_swcs_files_dependencies_and_compilers_remain_distinct(self):
        other_scope = copy.deepcopy(SOURCE_SCOPE)
        other_scope['files']['Lib.sol'] = _sha('changed dependency')
        compiler_scope = copy.deepcopy(SOURCE_SCOPE)
        compiler_scope['compilation_id'] = _sha('different compiler settings')
        values = [candidate('a'), candidate('different-swc', swc_id='SWC-104'),
            candidate('different-file', file='Lib.sol', snapshot_id=SOURCE_SCOPE['files']['Lib.sol']),
            candidate('different-dependency', source_scope=other_scope),
            candidate('different-compiler', source_scope=compiler_scope)]
        result = self.api().scoped_precision(values, [])
        self.assertEqual(result['U'], 5)
        self.assertEqual(len({u['id'] for u in result['quality_units']}), 5)

    def test_explicit_cause_groups_can_group_distinct_atomic_operations(self):
        values = [candidate('a', cause_group_id='source-proven-cause'),
            candidate('b', atomic_span=dict(start=70, end=90), cause_group_id='source-proven-cause')]
        result = self.api().scoped_precision(values, [judgment('a', 'FP')])
        self.assertEqual((result['TP'], result['FP'], result['U']), (0, 1, 0))
        self.assertEqual(result['counts']['quality_units'], 1)

    def test_conflicting_judgments_of_duplicate_variants_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'conflict'):
            self.api().scoped_precision([candidate('a'), candidate('b')],
                [judgment('a'), judgment('b', 'FP')])

    def test_conflicting_labels_for_one_id_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'conflict'):
            self.api().scoped_precision([candidate()], [judgment(), judgment(label='FP')])

    def test_unknown_or_stale_source_judgments_are_rejected(self):
        stale = copy.deepcopy(SOURCE_SCOPE)
        stale['files']['Lib.sol'] = _sha('stale dependency')
        for wrong in [judgment('not-in-candidate-scope'), judgment(source_scope=stale)]:
            with self.subTest(judgment=wrong), self.assertRaises(ValueError):
                self.api().scoped_precision([candidate()], [wrong])

    def test_malformed_judgments_are_rejected_instead_of_coerced(self):
        for wrong in [None, 'TP', {}, dict(candidate_id='a', label='TP'),
                judgment(label=True), judgment(label='negative'), judgment(extra='unscoped')]:
            with self.subTest(judgment=wrong), self.assertRaises(ValueError):
                self.api().scoped_precision([candidate()], [wrong])

    def test_malformed_or_unbound_candidates_are_rejected(self):
        for wrong in [candidate(snapshot_id=_sha('stale main source')),
                candidate(file='missing.sol'), candidate(source_scope={}),
                candidate(swc_id='unknown'), candidate(atomic_span=dict(start=50, end=30)),
                candidate(atomic_span=dict(start=True, end=51)), candidate(atomic_span=None)]:
            with self.subTest(candidate=wrong), self.assertRaises(ValueError):
                self.api().scoped_precision([wrong], [])

    def test_conflicting_duplicate_candidate_ids_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'candidate id'):
            self.api().scoped_precision([candidate(), candidate(swc_id='SWC-104')], [])

    def test_identical_hypothesis_gate_proves_preservation_without_inventing_precision(self):
        before = [candidate('a')]
        after = [candidate('a'), candidate('another-page', ast_node_id=13)]
        result = self.api().precision_admission_gate(before, after, [])
        self.assertTrue(result['admitted'])
        self.assertEqual(result['status'], 'preserved-by-identical-hypotheses')
        self.assertFalse(result['numerical_precision_certified'])
        self.assertIsNone(result['after']['precision'])

    def test_gate_does_not_ignore_invalid_judgments_when_hypotheses_are_identical(self):
        with self.assertRaises(ValueError):
            self.api().precision_admission_gate([candidate()], [candidate()], [judgment('unknown')])

    def test_new_hypotheses_with_partial_gold_cannot_be_admitted(self):
        before = [candidate('a')]
        after = before + [candidate('b', swc_id='SWC-104')]
        result = self.api().precision_admission_gate(before, after, [judgment('a')])
        self.assertFalse(result['admitted'])
        self.assertEqual(result['status'], 'unavailable-incomplete-judgments')
        self.assertFalse(result['numerical_precision_certified'])

    def test_complete_non_degraded_precision_and_zero_loss_can_be_admitted(self):
        before = [candidate('a'), candidate('b', atomic_span=dict(start=70, end=90))]
        after = before + [candidate('c', swc_id='SWC-104')]
        result = self.api().precision_admission_gate(before, after,
            [judgment('a'), judgment('b', 'FP'), judgment('c')])
        self.assertTrue(result['admitted'])
        self.assertEqual(result['status'], 'admitted-by-complete-scoped-judgments')
        self.assertTrue(result['numerical_precision_certified'])
        self.assertEqual(result['before']['precision'], 0.5)
        self.assertEqual(result['after']['precision'], 2/3)

    def test_complete_degraded_precision_is_rejected(self):
        before = [candidate('a')]
        result = self.api().precision_admission_gate(before,
            before + [candidate('b', swc_id='SWC-104')], [judgment('a'), judgment('b', 'FP')])
        self.assertFalse(result['admitted'])
        self.assertEqual(result['status'], 'rejected-precision-degradation')

    def test_removed_hypothesis_is_rejected_even_if_precision_improves(self):
        before = [candidate('a'), candidate('b', swc_id='SWC-104')]
        result = self.api().precision_admission_gate(before, [candidate('a')],
            [judgment('a'), judgment('b', 'FP')])
        self.assertFalse(result['admitted'])
        self.assertEqual(result['status'], 'rejected-hypothesis-loss')

    def test_empty_identical_gate_never_turns_zero_proposals_into_precision_one(self):
        result = self.api().precision_admission_gate([], [], [])
        self.assertTrue(result['admitted'])
        self.assertFalse(result['numerical_precision_certified'])
        self.assertIsNone(result['before']['precision'])
        self.assertIsNone(result['after']['precision'])


class CandidatePoolPreservationTests(PrecisionApiMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tests.collection.test_semantic_alignment import compiled, report
        from contract_evidence.collection.candidates import align_candidates
        from contract_evidence.collection.neural_candidates import augment_candidate_pool, build_neural_queries
        import json
        source = ('pragma solidity ^0.4.26; contract C { function f(address a,uint n) public '
                  '{ if(n>0){a.transfer(n);} } }')
        record = compiled(source, [report(source, 'unknown', category='unknown', quote='a.transfer(n)'),
            report(source, 'native', tool='mythril', category='SWC-107', quote='a.transfer(n)')])
        native = align_candidates(record)
        query = build_neural_queries(record, native)['queries'][0]
        target = next(n for n in query['allowed_nodes'] if n['code'] == 'a.transfer(n)')
        wire = dict(query_id=query['id'], query_sha256=query['query_sha256'],
            model_identity=dict(base_revision='488639f1ff808d1d3d0ba301aef8c11461451ec5',
                                adapter_sha256=None, run_id='precision-preservation-fixture'),
            raw_response=json.dumps(dict(swc_id='SWC-107', ast_node_id=target['ast_node_id'])))
        cls.pool = augment_candidate_pool(record, native, [wire])
        nullable_wire = copy.deepcopy(wire)
        nullable_wire['raw_response'] = json.dumps(dict(swc_id=None, ast_node_id=None))
        cls.nullable_pool = augment_candidate_pool(record, native, [wire, nullable_wire, {}])
        if not cls.pool['signals']:
            raise AssertionError('Real compiled fixture requires an accepted source-bound neural signal')

    def test_real_pool_deep_copy_preserves_complete_canonical_content(self):
        before = copy.deepcopy(self.pool)
        after = copy.deepcopy(self.pool)
        result = self.api().audit_preserved_candidate_set(before, after)
        self.assertTrue(result['valid'])
        self.assertEqual(result['issues'], [])
        self.assertEqual(result['digests']['before'], result['digests']['after'])
        self.assertEqual(result['counts']['before'], result['counts']['after'])
        self.assertEqual(before, self.pool)
        self.assertEqual(after, self.pool)

    def test_real_nullable_wires_and_idless_rejections_are_preserved(self):
        self.assertEqual(self.nullable_pool['signals'][-1]['status'], 'abstained')
        self.assertNotIn('id', self.nullable_pool['signals'][-1])
        self.assertTrue(self.nullable_pool['rejected'])
        result = self.api().audit_preserved_candidate_set(
            self.nullable_pool, copy.deepcopy(self.nullable_pool))
        self.assertTrue(result['valid'], result['issues'])
        self.assertEqual(result['counts']['before']['signals'], 2)

    def test_idless_nonnull_or_incomplete_signal_is_not_a_valid_abstention(self):
        for mode in ['nonnull', 'missing-wire', 'missing-model', 'invalid-response']:
            pool = copy.deepcopy(self.nullable_pool)
            signal = pool['signals'][-1]
            if mode == 'nonnull':
                signal['proposal'] = dict(swc_id='SWC-107', ast_node_id=123)
            elif mode == 'missing-wire':
                del signal['query_sha256']
            elif mode == 'missing-model':
                signal['model_identity'] = {}
            else:
                signal['raw_response'] = '{"swc_id":"SWC-107","ast_node_id":123}'
            with self.subTest(mode=mode):
                self.assertFalse(self.api().audit_preserved_candidate_set(pool, pool)['valid'])

    def test_changed_hypothesis_rejected_despite_unchanged_counts(self):
        after = copy.deepcopy(self.pool)
        entry = next(e for e in after['entries'] if e['neural_hypotheses'])
        entry['neural_hypotheses'][0]['swc_id'] = 'SWC-104'
        result = self.api().audit_preserved_candidate_set(self.pool, after)
        self.assertFalse(result['valid'])
        self.assertNotEqual(result['digests']['before'], result['digests']['after'])
        self.assertEqual(result['counts']['before'], result['counts']['after'])

    def test_model_identity_raw_response_votes_routing_and_provenance_are_frozen(self):
        mutations = [
            lambda pool: pool['signals'][0]['model_identity'].update(run_id='changed-model-run'),
            lambda pool: pool['signals'][0].update(raw_response='changed raw provenance'),
            lambda pool: pool['entries'][0].update(static_swc_votes={'SWC-104': ['forged-tool']}),
            lambda pool: pool['entries'][0].update(review_routing={'status': 'changed-route'}),
            lambda pool: pool['entries'][0]['native_snapshot'].update(record_ids=['forged-report']),
        ]
        for mutate in mutations:
            after = copy.deepcopy(self.pool)
            mutate(after)
            with self.subTest(mutation=mutate):
                result = self.api().audit_preserved_candidate_set(self.pool, after)
                self.assertFalse(result['valid'])
                self.assertIn('candidate_pool_content_changed', result['issues'])

    def test_removed_added_or_replaced_core_anchors_are_rejected(self):
        for mode in ['remove', 'add', 'replace']:
            after = copy.deepcopy(self.pool)
            entry = next(e for e in after['entries'] if e['native_anchors'])
            if mode == 'remove':
                entry['native_anchors'].pop()
            elif mode == 'add':
                anchor = copy.deepcopy(entry['native_anchors'][0])
                anchor['id'] = 'forged-anchor'
                entry['native_anchors'].append(anchor)
            else:
                entry['native_anchors'][0]['start'] += 1
            with self.subTest(mode=mode):
                self.assertFalse(self.api().audit_preserved_candidate_set(self.pool, after)['valid'])

    def test_removed_or_added_pool_entries_are_rejected(self):
        for mode in ['remove', 'add']:
            after = copy.deepcopy(self.pool)
            if mode == 'remove':
                after['entries'].pop()
            else:
                entry = copy.deepcopy(after['entries'][0])
                entry['id'] = 'new-entry'
                after['entries'].append(entry)
            with self.subTest(mode=mode):
                self.assertFalse(self.api().audit_preserved_candidate_set(self.pool, after)['valid'])

    def test_object_key_order_is_canonical_but_list_order_remains_frozen(self):
        after = {k: copy.deepcopy(self.pool[k]) for k in reversed(self.pool)}
        self.assertTrue(self.api().audit_preserved_candidate_set(self.pool, after)['valid'])
        self.assertGreater(len(after['entries'][0]['record_ids']), 1)
        after['entries'][0]['record_ids'].reverse()
        self.assertFalse(self.api().audit_preserved_candidate_set(self.pool, after)['valid'])

    def test_overlay_must_remain_outside_the_frozen_pool(self):
        after = copy.deepcopy(self.pool)
        after['structural_context'] = []
        self.assertFalse(self.api().audit_preserved_candidate_set(self.pool, after)['valid'])

    def test_malformed_non_json_pools_fail_closed(self):
        for value in [None, {}, dict(entries='bad'), dict(entries=[], unknown=float('nan')),
                dict(entries=[dict(id='repeat'), dict(id='repeat')]),
                dict(entries=[], unknown=object())]:
            with self.subTest(pool=value):
                result = self.api().audit_preserved_candidate_set(value, value)
                self.assertFalse(result['valid'])
                self.assertTrue(result['issues'])


if __name__ == '__main__':
    unittest.main()
