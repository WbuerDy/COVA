"""The audit inspects frozen rows; candidate labels cannot certify evidence gold."""
from tests.support.paths import PROJECT_ROOT
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = PROJECT_ROOT


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def candidate_row(name, categories, *, group=None, findings=None):
    source = f'contract {name} {{ function f() public {{ }} }}'
    targets = [dict(category=category, file='contract.sol', start_line=1,
                    end_line=1, question='Could this operation permit the mechanism?')
               for category in categories]
    messages = [dict(role='user', content=source),
                dict(role='assistant', content=json.dumps({'candidates': targets}))]
    return dict(id=name, source=source, filename='contract.sol', start_line=1,
                targets=targets, messages=messages, group_id=group or name,
                provenance=dict(visible_source_sha256=digest(source),
                                messages_sha256=digest(json.dumps(messages, sort_keys=True,
                                    separators=(',', ':'), ensure_ascii=False)),
                                supporting_findings=findings or []))


def write_corpus(directory, train, validation=None, **claims):
    manifest = dict(schema='elsa-public-candidates-500-v1', training_ready=True,
                    outputs={}, counts={}, **claims)
    splits = {'train': train}
    if validation is not None:
        splits['validation'] = validation
    for split, rows in splits.items():
        content = ''.join(json.dumps(row) + '\n' for row in rows)
        (directory / f'{split}.jsonl').write_text(content)
        manifest['outputs'][split] = {'sha256': digest(content)}
        manifest['counts'][split] = len(rows)
    (directory / 'manifest.json').write_text(json.dumps(manifest))
    return manifest


class TrainingReadinessTests(unittest.TestCase):
    def audit(self, path):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.evaluations.evidence_training_readiness'),
                             'readiness audit implementation missing')
        from contract_evidence.evaluations.evidence_training_readiness import audit_corpus
        return audit_corpus(path)

    def test_legacy_ready_and_fabricated_aggregates_cannot_replace_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            write_corpus(path, [candidate_row('A', ['SWC-107', 'SWC-107'])],
                         category_counts={'train': {'SWC-101': 100}},
                         evidence_task_counts={'evidence': 900, 'gap': 900},
                         verified_negative_count=900)
            report = self.audit(path)
            train = report['splits']['train']
            self.assertEqual(train['rows'], 1)
            self.assertEqual(train['families']['reentrancy']['annotated_targets'], 2)
            self.assertEqual(train['families']['reentrancy']['rows'], 1)
            self.assertEqual(train['task_coverage'], {'candidate': 1, 'evidence': 0, 'gap': 0})
            self.assertEqual(train['verified_states'], {'risk': 0, 'protection': 0, 'unknown': 0})
            self.assertFalse(report['training_ready'])
            self.assertFalse(report['eligible_for_full_run'])
            self.assertEqual(report['integrity']['aggregate_mismatches'][0]['field'],
                             'category_counts.train')
            self.assertIn('arithmetic', report['missing_families'])

    def test_native_other_submechanisms_remain_distinct_from_mixed_legacy_other(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            write_corpus(path, [candidate_row('A', ['SWC-109', 'short_address', 'benchmark_other'])])
            report = self.audit(path)
            family = report['splits']['train']['families']['historical_other']
            self.assertEqual(family['annotated_targets'], 3)
            self.assertEqual(family['native_submechanisms'],
                             {'SWC-109': 1, 'short_address': 1, 'unresolved_legacy_other': 1})
            self.assertEqual(len(report['splits']['train']['families']), 9)

    def test_nine_balanced_candidate_classes_still_lack_evidence_supervision(self):
        labels = ['SWC-105', 'SWC-101', 'SWC-120', 'SWC-128', 'SWC-114',
                  'SWC-107', 'SWC-109', 'SWC-116', 'SWC-104']
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            write_corpus(path, [candidate_row('C' + str(i), [label]) for i, label in enumerate(labels)])
            report = self.audit(path)
            self.assertEqual(report['missing_families'], [])
            self.assertTrue(report['observed_target_balance']['within_tolerance'])
            self.assertFalse(report['training_ready'])
            self.assertIn('evidence_supervision_missing', {d['code'] for d in report['deficits']})
            self.assertIn('independent_supervision_verification', report['unsupported_criteria'])

    def test_empty_candidates_and_unknown_claims_do_not_become_verified_negatives(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            row = candidate_row('A', [])
            row.update(label='safe', verified=True, evidence_state='unknown',
                       evidence_tasks=[{'state': 'protection', 'verified': True}])
            write_corpus(path, [row])
            train = self.audit(path)['splits']['train']
            self.assertEqual(train['empty_candidate_rows'], 1)
            self.assertEqual(train['verified_states']['protection'], 0)
            self.assertEqual(train['verified_states']['unknown'], 0)

    def test_output_bytes_must_match_manifest_even_when_training_ready(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            write_corpus(path, [candidate_row('A', ['SWC-107'])])
            with (path / 'train.jsonl').open('a') as stream:
                stream.write('\n')
            with self.assertRaisesRegex(ValueError, 'train.*hash mismatch'):
                self.audit(path)

    def test_source_and_assistant_target_mismatch_are_rejected_after_manifest_refreeze(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            row = candidate_row('A', ['SWC-107'])
            row['source'] += ' '
            write_corpus(path, [row])
            with self.assertRaisesRegex(ValueError, 'visible source hash mismatch'):
                self.audit(path)
            row = candidate_row('A', ['SWC-107'])
            row['targets'][0]['category'] = 'SWC-101'
            write_corpus(path, [row])
            with self.assertRaisesRegex(ValueError, 'assistant.*target mismatch'):
                self.audit(path)

    def test_validation_examples_cannot_fill_training_family_deficits(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            write_corpus(path, [candidate_row('A', ['SWC-107'], group='shared')],
                         [candidate_row('B', ['SWC-101'], group='shared')])
            report = self.audit(path)
            self.assertIn('arithmetic', report['missing_families'])
            self.assertEqual(report['split_overlap']['declared_group_ids'], ['shared'])
            self.assertFalse(report['training_ready'])

    def test_unknown_project_provenance_is_not_inferred_from_clone_group_or_repository(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            finding = dict(annotation_source_type='published_sft_candidate_annotation',
                           corpus_repository='https://example.invalid/data',
                           contract_family_names=['NamedContract'],
                           project_provenance='unknown; anonymous source, project independence unverified')
            write_corpus(path, [candidate_row('A', ['SWC-107'], findings=[finding])])
            provenance = self.audit(path)['splits']['train']['provenance']
            self.assertEqual(provenance['rows_without_project_metadata'], 1)
            self.assertEqual(provenance['declared_project_keys'], [])
            self.assertEqual(provenance['verified_independent_projects'], 0)
            self.assertEqual(provenance['declared_group_count'], 1)

    def test_cli_writes_report_to_fresh_output_and_refuses_overwrite(self):
        script = ROOT / 'scripts/audits' / 'audit_evidence_training_readiness.py'
        self.assertTrue(script.exists(), 'readiness CLI missing')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            write_corpus(path, [candidate_row('A', ['SWC-107'])])
            output = path / 'readiness.json'
            args = [sys.executable, '-B', str(script), '--data', str(path), '--output', str(output)]
            result = subprocess.run(args, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            first = output.read_bytes()
            self.assertFalse(json.loads(first)['training_ready'])
            result = subprocess.run(args, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(output.read_bytes(), first)


if __name__ == '__main__':
    unittest.main()
