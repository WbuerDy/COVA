from tests.support.paths import PROJECT_ROOT
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from contract_evidence.common.taxonomy import SMARTBUGS_LEGACY_UNION_FAMILY_POLICY

try:
    from contract_evidence.evaluations.evidence_reference import audit_reference, scope_digest
except ImportError:
    audit_reference = scope_digest = None


def fixture(root, state='resolvable', truth='supported', identifier='case'):
    source = 'contract C { function f() public {} }\n'
    (root / 'source.sol').write_text(source)
    sources = [dict(id='S', path='source.sol', sha256=hashlib.sha256(source.encode()).hexdigest())]
    case = dict(id=identifier, category='SWC-104', materials=['S'],
        operations=[dict(id='call', source_id='S', start_byte=13, end_byte=35)],
        assumptions=[], project_key='project-a', lineage_keys=[], split='development',
        world_truth=truth, decidability=state, review_artifact_id=None)
    bundle = dict(schema='evidence-reference-v1', family_policy=SMARTBUGS_LEGACY_UNION_FAMILY_POLICY,
                  sources=sources, artifacts=[], cases=[case], links=[])
    return bundle


def review(root, bundle, index=0):
    case = bundle['cases'][index]
    value = dict(schema='evidence-reference-review-v1', case_id=case['id'],
        scope_sha256=scope_digest(case, bundle['sources']),
        world_truth=case['world_truth'], decidability=case['decidability'],
        reviewer='independent-reviewer', generator='annotation-author', output_blind=True,
        method='source_review', rationale='Independent source argument, not a model verdict.',
        premises=['The frozen assumptions hold.'], operation_ids=[o['id'] for o in case['operations']],
        missing_premises=[], alternatives=[])
    if case['decidability'] == 'genuinely_insufficient':
        value.update(missing_premises=['The external implementation is absent from the authorized snapshot.'],
            alternatives=[dict(verdict='supported', explanation='A failing implementation leaves the operation unhandled.'),
                          dict(verdict='refuted', explanation='An implementation that always reverts prevents normal continuation.')])
    name = case['id'] + '-review.json'
    raw = json.dumps(value).encode()
    (root / name).write_bytes(raw)
    artifact = dict(id='review-' + case['id'], path=name, sha256=hashlib.sha256(raw).hexdigest())
    bundle['artifacts'].append(artifact)
    case['review_artifact_id'] = artifact['id']
    return value, artifact


class ReferenceIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(callable(audit_reference), 'reference auditor is not implemented')
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_reviewed_source_reference_is_integrity_only_not_qualification(self):
        bundle = fixture(self.root)
        review(self.root, bundle)
        before = copy.deepcopy(bundle)
        result = audit_reference(bundle, self.root)
        self.assertEqual(result['counts']['resolvable'], 1)
        self.assertEqual(result['cases'][0]['scope_sha256'], scope_digest(bundle['cases'][0], bundle['sources']))
        self.assertFalse(result['semantic_truth_verified'])
        self.assertFalse(result['project_independence_verified'])
        self.assertFalse(result['eligible_for_full_run'])
        self.assertEqual(bundle, before)

    def test_unreviewed_annotations_have_no_automatic_world_gold(self):
        bundle = fixture(self.root, state='unreviewed', truth=None)
        bundle['cases'][0]['operations'] = []
        result = audit_reference(bundle, self.root)
        self.assertEqual(result['counts']['unreviewed'], 1)
        self.assertEqual(result['counts']['missing_world_truth'], 1)
        bundle['cases'][0]['world_truth'] = 'supported'
        with self.assertRaises(ValueError):
            audit_reference(bundle, self.root)

    def test_world_truth_does_not_imply_resolvable_visible_context(self):
        bundle = fixture(self.root, state='genuinely_insufficient', truth='supported')
        review(self.root, bundle)
        result = audit_reference(bundle, self.root)
        self.assertEqual(result['counts']['genuinely_insufficient'], 1)
        self.assertEqual(result['counts']['resolvable'], 0)

    def test_scope_digest_excludes_answers_but_binds_context_and_target(self):
        bundle = fixture(self.root)
        case = bundle['cases'][0]
        original = scope_digest(case, bundle['sources'])
        case.update(world_truth='refuted', decidability='unreviewed', review_artifact_id='other')
        self.assertEqual(scope_digest(case, bundle['sources']), original)
        case['assumptions'].append('A different execution environment')
        self.assertNotEqual(scope_digest(case, bundle['sources']), original)

    def test_stale_source_artifact_and_changed_operation_do_not_inherit_review(self):
        for mutation in ('source', 'artifact', 'operation'):
            with self.subTest(mutation=mutation):
                bundle = fixture(self.root)
                _, artifact = review(self.root, bundle)
                if mutation == 'source':
                    (self.root / 'source.sol').write_text('changed')
                elif mutation == 'artifact':
                    (self.root / artifact['path']).write_text('{}')
                else:
                    bundle['cases'][0]['operations'][0]['end_byte'] -= 1
                with self.assertRaises(ValueError):
                    audit_reference(bundle, self.root)

    def test_incomplete_refutation_and_unspecified_unknown_are_rejected(self):
        for mode in ('missing_operation', 'missing_premise', 'single_alternative', 'same_author', 'seen_outputs'):
            with self.subTest(mode=mode):
                state = 'resolvable' if mode == 'missing_operation' else 'genuinely_insufficient'
                bundle = fixture(self.root, state=state, truth='refuted')
                value, artifact = review(self.root, bundle)
                if mode == 'missing_operation': value['operation_ids'] = []
                if mode == 'missing_premise': value['missing_premises'] = []
                if mode == 'single_alternative': value['alternatives'].pop()
                if mode == 'same_author': value['reviewer'] = value['generator']
                if mode == 'seen_outputs': value['output_blind'] = False
                raw = json.dumps(value).encode()
                (self.root / artifact['path']).write_bytes(raw)
                artifact['sha256'] = hashlib.sha256(raw).hexdigest()
                with self.assertRaises(ValueError):
                    audit_reference(bundle, self.root)

    def test_world_gold_needs_its_argument_even_when_decidability_is_unreviewed(self):
        for missing in ('premises', 'operation_ids'):
            with self.subTest(missing=missing):
                bundle = fixture(self.root, state='unreviewed', truth='refuted')
                value, artifact = review(self.root, bundle)
                value[missing] = []
                raw = json.dumps(value).encode()
                (self.root / artifact['path']).write_bytes(raw)
                artifact['sha256'] = hashlib.sha256(raw).hexdigest()
                with self.assertRaises(ValueError):
                    audit_reference(bundle, self.root)

    def test_artifact_symlink_outside_root_and_mid_unicode_span_are_rejected(self):
        with tempfile.TemporaryDirectory() as outside:
            bundle = fixture(self.root, state='unreviewed', truth=None)
            external = Path(outside) / 'source.sol'
            external.write_bytes((self.root / 'source.sol').read_bytes())
            (self.root / 'source.sol').unlink()
            (self.root / 'source.sol').symlink_to(external)
            with self.assertRaises(ValueError):
                audit_reference(bundle, self.root)
        (self.root / 'source.sol').unlink()
        bundle = fixture(self.root, state='unreviewed', truth=None)
        raw = '合约'.encode()
        (self.root / 'source.sol').write_bytes(raw)
        bundle['sources'][0]['sha256'] = hashlib.sha256(raw).hexdigest()
        bundle['cases'][0]['operations'][0].update(start_byte=1, end_byte=4)
        with self.assertRaises(ValueError):
            audit_reference(bundle, self.root)

    def test_invalid_spans_categories_duplicates_and_unknown_fields_fail_closed(self):
        for mode in ('span', 'bool_span', 'category', 'duplicate', 'unknown_field'):
            with self.subTest(mode=mode):
                bundle = fixture(self.root, state='unreviewed', truth=None)
                case = bundle['cases'][0]
                if mode == 'span': case['operations'][0]['end_byte'] = 10000
                if mode == 'bool_span': case['operations'][0]['start_byte'] = True
                if mode == 'category': case['category'] = 'invented-vulnerability'
                if mode == 'duplicate': bundle['cases'].append(copy.deepcopy(case))
                if mode == 'unknown_field': case['model_says_resolvable'] = True
                with self.assertRaises(ValueError):
                    audit_reference(bundle, self.root)

    def test_explicit_links_join_project_components_transitively(self):
        bundle = fixture(self.root, state='unreviewed', truth=None)
        a = bundle['cases'][0]
        a.update(id='a', split='train')
        b, c = copy.deepcopy(a), copy.deepcopy(a)
        b.update(id='b', project_key='project-b', split='unassigned')
        c.update(id='c', project_key='project-c', split='confirmation')
        # Different target sources prevent the exact-source shortcut.
        for case in (b, c):
            name = case['id'] + '.sol'
            raw = ('contract ' + case['id'] + ' {}').encode()
            (self.root / name).write_bytes(raw)
            bundle['sources'].append(dict(id=case['id'], path=name, sha256=hashlib.sha256(raw).hexdigest()))
            case.update(materials=[case['id']], operations=[])
        bundle['cases'].extend([b, c])
        (self.root / 'lineage.txt').write_text('Recorded repair/fork relationships')
        bundle['artifacts'].append(dict(id='lineage', path='lineage.txt',
            sha256=hashlib.sha256((self.root / 'lineage.txt').read_bytes()).hexdigest()))
        bundle['links'] = [dict(left='a', right='b', kind='fork', artifact_id='lineage'),
                           dict(left='b', right='c', kind='repair_pair', artifact_id='lineage')]
        result = audit_reference(bundle, self.root)
        self.assertEqual(len(result['components']), 1)
        self.assertEqual(result['split_conflicts'][0]['case_ids'], ['a', 'b', 'c'])

    def test_cli_audits_real_files_and_never_overwrites_output(self):
        bundle = fixture(self.root, state='unreviewed', truth=None)
        reference = self.root / 'reference.json'
        reference.write_text(json.dumps(bundle))
        output = self.root / 'out.json'
        script = PROJECT_ROOT / 'scripts/audits/audit_evidence_reference.py'
        command = [sys.executable, '-B', str(script), '--root', str(self.root),
                   '--reference', str(reference), '--output', str(output)]
        first = subprocess.run(command, text=True, capture_output=True)
        self.assertEqual(first.returncode, 0, first.stderr)
        original = output.read_bytes()
        self.assertFalse(json.loads(original)['reference_audit']['eligible_for_full_run'])
        second = subprocess.run(command, text=True, capture_output=True)
        self.assertNotEqual(second.returncode, 0)
        self.assertEqual(output.read_bytes(), original)

    def test_cli_pairing_preserves_missing_predictions_and_requires_both_arms(self):
        bundle = fixture(self.root)
        review(self.root, bundle)
        reference = self.root / 'reference.json'
        reference.write_text(json.dumps(bundle))
        baseline, current = self.root / 'baseline.json', self.root / 'current.json'
        baseline.write_text(json.dumps([dict(case_id='case',
            scope_sha256=scope_digest(bundle['cases'][0], bundle['sources']), verdict='insufficient')]))
        current.write_text('[]')
        output = self.root / 'out.json'
        script = PROJECT_ROOT / 'scripts/audits/audit_evidence_reference.py'
        command = [sys.executable, '-B', str(script), '--root', str(self.root),
                   '--reference', str(reference), '--baseline', str(baseline), '--output', str(output)]
        incomplete = subprocess.run(command, text=True, capture_output=True)
        self.assertNotEqual(incomplete.returncode, 0)
        self.assertFalse(output.exists())
        completed = subprocess.run(command + ['--current', str(current)], text=True, capture_output=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(output.read_text())
        self.assertEqual(set(result['input_files']), {'reference', 'baseline', 'current'})
        comparison = result['comparison']
        self.assertFalse(comparison['protocol_complete'])
        self.assertEqual(comparison['paired']['resolvable_correct_resolution']['denominator'], 1)
        self.assertEqual(comparison['arms']['current']['detection']['false_negatives'], 1)


if __name__ == '__main__':
    unittest.main()
