"""Freeze only source-bound, admitted, licensed and unexposed evidence cases."""
from tests.support.paths import PROJECT_ROOT
import copy
import hashlib
import importlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from contract_evidence.learning.evidence_rl import build_messages


LEGACY_FAMILIES = ['access_control', 'arithmetic', 'bad_randomness',
                   'denial_of_service', 'front_running', 'historical_other',
                   'reentrancy', 'time_manipulation', 'unchecked_low_level_calls']


def module():
    try:
        return importlib.import_module('scripts.training.prepare_evidence_rl')
    except ModuleNotFoundError as error:
        raise AssertionError('The admission-bound episode freezing entrypoint is missing') from error


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class PrepareEvidenceRLTests(unittest.TestCase):
    def fixture(self, root):
        cases, admitted = [], []
        for i in range(12):
            source = ('// SPDX-License-Identifier: MIT\n'
                      f'contract Bank{i} {{\n'
                      'modifier ownerOnly() { require(msg.sender == owner); _; }\n'
                      'function pay() external ownerOnly { payable(msg.sender).transfer(1); }\n'
                      'function other() external pure returns(uint) { return 10; }\n'
                      '}\n')
            path = root / f'source-{i}.sol'
            path.write_text(source)
            group = 0 if i == 1 else i
            admitted.append(dict(id=f'source-{i}', source_id='paper-artifact',
                                 source_path=path.name, source_sha256=digest(path), sha256=digest(path),
                                 project_id=f'actual-project-{group}',
                                 split_group=f'actual-group-{group}', project_group=f'project-{group}',
                                 clone_group=f'clone-{group}', project_keys=[f'key-{group}'],
                                 license='MIT', license_basis='source_spdx',
                                 repository_url='https://example.org/pinned-source', revision='abc123',
                                 primary_training_eligible=False))
            cases.append(dict(case_id=f'private-case-{i}', source_record_id=f'source-{i}',
                              source_path=path.name, source_sha256=digest(path),
                              project_id='stale-project', split_group='stale-group',
                              project_group='stale-project-group', clone_group='stale-clone',
                              family='access_control' if i < 10 else 'arithmetic',
                              claim_true='pay applies the sender equality check in ownerOnly.',
                              claim_false='pay bypasses the sender equality check in ownerOnly.',
                              evidence_spans=[dict(key=k, start_line=n, end_line=n,
                                                   quote=source.splitlines()[n-1])
                                              for k,n in [('guard',3),('pay',4),('other',5)]],
                              required_keys=['guard','pay'], relation=[['guard','guards','pay']],
                              missing_key='pay', review=dict(rationale='private-review-sentinel')))
        annotations = root / 'annotations.json'
        admitted_path = root / 'admitted.jsonl'
        coverage = root / 'coverage.json'
        annotations.write_text(json.dumps(dict(cases=cases)))
        admitted_path.write_text(''.join(json.dumps(row)+'\n' for row in admitted))
        coverage.write_text(json.dumps(dict(datasets=dict(smartbugs_curated=dict(
            family_annotation_counts={family:1 for family in LEGACY_FAMILIES},
            category_annotation_counts={'benchmark_other':1})),
            limits=['Historical OTHER is not a native short-address label.'])))
        return dict(root=root, annotations=[annotations], admitted=admitted_path,
                    coverage=coverage, output=root/'pilot', seed=42), cases, admitted

    def save(self, args, cases, admitted):
        args['annotations'][0].write_text(json.dumps(dict(cases=cases)))
        args['admitted'].write_text(''.join(json.dumps(row)+'\n' for row in admitted))

    def test_freeze_uses_authoritative_groups_and_reports_real_coverage(self):
        # Trusting stale annotation groups would collapse every case into one group.
        with tempfile.TemporaryDirectory() as tmp:
            args, cases, admitted = self.fixture(Path(tmp))
            manifest = module().prepare_dataset(**args)
            rows = []
            for split in ('train','validation','test'):
                path = args['output'] / f'{split}.jsonl'
                these = [json.loads(line) for line in path.read_text().splitlines()]
                self.assertTrue(these)
                self.assertTrue(all(row['split'] == split for row in these))
                self.assertEqual(manifest['outputs'][split]['sha256'], digest(path))
                rows += these
            self.assertEqual(len(rows),36)
            self.assertEqual(manifest['counts']['cases'],12)
            self.assertEqual(manifest['counts']['projects'],11)
            self.assertEqual(manifest['counts']['split_groups'],11)
            self.assertEqual(manifest['counts']['assessment_counts'],
                             {'supported':12,'refuted':12,'insufficient':12})
            self.assertEqual(manifest['coverage']['missing_legacy_families'],
                             ['bad_randomness','denial_of_service','front_running',
                              'historical_other','reentrancy','time_manipulation',
                              'unchecked_low_level_calls'])
            by_case = {row['case_id']:row for row in rows}
            self.assertEqual(by_case['private-case-0']['split'],by_case['private-case-1']['split'])
            for row in rows:
                i = int(row['provenance']['source_record_id'].split('-')[-1])
                actual = admitted[i]
                self.assertEqual(row['split_group'],actual['split_group'])
                for field in ('project_id','project_group','clone_group','license'):
                    self.assertEqual(row['provenance'][field],actual[field])
                payload = json.loads(build_messages(row)[-1]['content'])
                self.assertEqual(set(payload),{'proposition','evidence','scope'})
                prompt = json.dumps(build_messages(row))
                for secret in ('private-case','private-review-sentinel','source_record_id',
                               'target_action','source_sha256','actual-project','stale-group'):
                    self.assertNotIn(secret,prompt)
            self.assertEqual(manifest['inputs']['admitted']['sha256'],digest(args['admitted']))
            self.assertEqual(manifest['inputs']['annotations'][0]['sha256'],digest(args['annotations'][0]))
            self.assertEqual(manifest['inputs']['coverage']['sha256'],digest(args['coverage']))
            self.assertEqual(json.loads((args['output']/'manifest.json').read_text()),manifest)

    def test_unknown_source_and_duplicate_case_identity_fail_without_output(self):
        for mutation, message in [('unknown','admitted'),('duplicate','case_id')]:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                args,cases,admitted=self.fixture(Path(tmp))
                if mutation == 'unknown': cases[0]['source_record_id']='quarantined-source'
                else: cases[1]['case_id']=cases[0]['case_id']
                self.save(args,cases,admitted)
                with self.assertRaisesRegex(ValueError,message): module().prepare_dataset(**args)
                self.assertFalse(args['output'].exists())

    def test_ambiguous_admitted_identity_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            args,cases,admitted=self.fixture(Path(tmp))
            admitted.append(copy.deepcopy(admitted[0]));self.save(args,cases,admitted)
            with self.assertRaisesRegex(ValueError,'admitted.*id|Duplicate.*id'):
                module().prepare_dataset(**args)
            self.assertFalse(args['output'].exists())

    def test_annotation_cannot_substitute_admitted_path_hash_or_quote(self):
        for mutation,message in [('path','path'),('hash','hash'),('quote','quote'),('bytes','hash')]:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                args,cases,admitted=self.fixture(Path(tmp))
                if mutation == 'path': cases[0]['source_path']=cases[1]['source_path']
                elif mutation == 'hash': cases[0]['source_sha256']='0'*64
                elif mutation == 'quote': cases[0]['evidence_spans'][0]['quote']='require(true);'
                else: (args['root']/cases[0]['source_path']).write_text('contract Changed {}')
                self.save(args,cases,admitted)
                with self.assertRaisesRegex(ValueError,message): module().prepare_dataset(**args)
                self.assertFalse(args['output'].exists())

    def test_historical_admission_does_not_authorize_a_comment_only_episode_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            args,cases,admitted=self.fixture(Path(tmp))
            source='// SPDX-License-Identifier: MIT\n// blank\n// guard\n// pay\n// other\n'
            path=args['root']/cases[0]['source_path'];path.write_text(source)
            cases[0]['source_sha256']=admitted[0]['source_sha256']=admitted[0]['sha256']=digest(path)
            for span in cases[0]['evidence_spans']:
                span['quote']=source.splitlines()[span['start_line']-1]
            self.save(args,cases,admitted)
            with self.assertRaisesRegex(ValueError,'[Ee]mpty|nonempty'):
                module().prepare_dataset(**args)
            self.assertFalse(args['output'].exists())

    def test_non_open_or_unsubstantiated_source_license_is_quarantined(self):
        for license_id in ['BUSL-1.1','UNLICENSED',None,'MIT OR BUSL-1.1']:
            with self.subTest(license=license_id), tempfile.TemporaryDirectory() as tmp:
                args,cases,admitted=self.fixture(Path(tmp))
                admitted[0]['license']=license_id
                self.save(args,cases,admitted)
                manifest=module().prepare_dataset(**args)
                self.assertEqual(manifest['counts']['cases'],11)
                rejection=manifest['rejected_cases'][0]
                self.assertEqual(rejection['case_id'],'private-case-0')
                self.assertIn('license',rejection['reasons'][0])
                self.assertEqual(rejection['license'],license_id)

    def test_admitted_license_must_match_an_explicit_identifier_in_the_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            args,cases,admitted=self.fixture(Path(tmp))
            admitted[0]['license']='GPL-3.0-only';self.save(args,cases,admitted)
            manifest=module().prepare_dataset(**args)
            self.assertEqual(manifest['counts']['cases'],11)
            self.assertIn('source_spdx',manifest['rejected_cases'][0]['reasons'][0])

    def test_real_prior_exposure_quarantines_cases_and_is_hashed(self):
        with tempfile.TemporaryDirectory() as tmp:
            args,cases,admitted=self.fixture(Path(tmp))
            audit=args['root']/'exposure.json'
            audit.write_text(json.dumps(dict(recommended_quarantine_cases=[
                dict(case_id='private-case-0',reason='Prior training project exposure'),
                'private-case-11'])))
            args['exposure_audit']=audit
            manifest=module().prepare_dataset(**args)
            self.assertEqual(manifest['counts']['cases'],9)
            self.assertEqual({r['case_id'] for r in manifest['rejected_cases']},
                             {'private-case-0','private-case-1','private-case-11'})
            self.assertEqual(manifest['inputs']['exposure_audit']['sha256'],digest(audit))
            self.assertTrue(any('Prior training project exposure' in reason
                                for row in manifest['rejected_cases'] for reason in row['reasons']))

    def test_exposure_anchor_outside_annotations_still_quarantines_its_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            args,cases,admitted=self.fixture(Path(tmp))
            self.save(args,cases[1:],admitted)
            audit=args['root']/'exposure.json'
            audit.write_text(json.dumps(dict(recommended_quarantine_cases=['private-case-0'],
                cases=[dict(case_id='private-case-0',source_record_id='source-0',
                            quarantine_reasons=['prior executed training project'])])))
            args['exposure_audit']=audit
            manifest=module().prepare_dataset(**args)
            self.assertEqual(manifest['counts']['cases'],10)
            self.assertEqual([r['case_id'] for r in manifest['rejected_cases']],['private-case-1'])

    def test_unresolvable_or_stale_exposure_audit_fails_closed(self):
        for mutation in ('missing_anchor','stale_hash'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                args,cases,admitted=self.fixture(Path(tmp))
                audit=args['root']/'exposure.json'
                document=dict(recommended_quarantine_cases=[])
                if mutation == 'missing_anchor': document['recommended_quarantine_cases']=['unknown-case']
                else: document['dedup_admitted_input']=dict(sha256='0'*64)
                audit.write_text(json.dumps(document));args['exposure_audit']=audit
                with self.assertRaisesRegex(ValueError,'[Ee]xposure|[Aa]udit'):
                    module().prepare_dataset(**args)
                self.assertFalse(args['output'].exists())

    def test_inconsistent_project_or_clone_grouping_fails_before_freeze(self):
        for field in ('project_group','clone_group'):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as tmp:
                args,cases,admitted=self.fixture(Path(tmp))
                admitted[5][field]=admitted[0][field];self.save(args,cases,admitted)
                with self.assertRaisesRegex(ValueError,'group'): module().prepare_dataset(**args)
                self.assertFalse(args['output'].exists())

    def test_existing_output_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            args,cases,admitted=self.fixture(Path(tmp))
            args['output'].mkdir(); marker=args['output']/'manifest.json'
            marker.write_text('original')
            with self.assertRaisesRegex(ValueError,'exist|overwrite'): module().prepare_dataset(**args)
            self.assertEqual(marker.read_text(),'original')
            self.assertEqual(list(args['output'].iterdir()),[marker])

    def test_cli_accepts_repeated_annotations_and_writes_all_splits(self):
        with tempfile.TemporaryDirectory() as tmp:
            args,cases,admitted=self.fixture(Path(tmp))
            second=args['root']/'more-annotations.json'
            args['annotations'][0].write_text(json.dumps(dict(cases=cases[:6])))
            second.write_text(json.dumps(dict(cases=cases[6:])))
            script=PROJECT_ROOT/'scripts/training' / 'prepare_evidence_rl.py'
            result=subprocess.run([sys.executable,str(script),'--root',str(args['root']),
                '--annotations',str(args['annotations'][0]),'--annotations',str(second),
                '--admitted',str(args['admitted']),'--coverage',str(args['coverage']),
                '--output',str(args['output']),'--seed','42'],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(json.loads((args['output']/'manifest.json').read_text())['counts']['cases'],12)

    def test_completion_mode_freezes_variants_and_real_source_retrieval(self):
        with tempfile.TemporaryDirectory() as tmp:
            args,cases,admitted=self.fixture(Path(tmp))
            script=PROJECT_ROOT/'scripts/training' / 'prepare_evidence_rl.py'
            result=subprocess.run([sys.executable,str(script),'--root',str(args['root']),
                '--annotations',str(args['annotations'][0]),'--admitted',str(args['admitted']),
                '--coverage',str(args['coverage']),'--output',str(args['output']),
                '--task-mode','completion'],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            manifest=json.loads((args['output']/'manifest.json').read_text())
            self.assertEqual(manifest['task_mode'],'completion')
            self.assertEqual(manifest['counts']['variant_counts'],
                             {'organize':12,'retrieve':12,'unavailable':12})
            self.assertNotIn('assessment_counts',manifest['counts'])
            for receipt in manifest['implementation_files']:
                self.assertEqual(receipt['sha256'],digest(Path(receipt['path'])))
            environment=importlib.import_module('contract_evidence.learning.evidence_completion')
            for split in ('train','validation','test'):
                rows=[json.loads(line) for line in (args['output']/f'{split}.jsonl').read_text().splitlines()]
                for episode in rows:
                    self.assertNotIn('target_action',episode)
                    state=environment.reset(episode)
                    prompt=json.dumps(environment.build_messages(episode,state))
                    for secret in ('private-case','private-review-sentinel','target_action',
                                   'source_sha256','source_record_id','required_ids','required_relations'):
                        self.assertNotIn(secret,prompt)
                    for decision in environment.demonstration(episode,root=args['root']):
                        state=environment.step(episode,state,json.dumps(decision['action']),root=args['root'])
                    score=environment.score_state(episode,state)
                    self.assertTrue(score['exact'],(episode['episode_id'],score))

    def test_packet_mode_freezes_versioned_verifier_packets_with_alternative_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            args,cases,admitted=self.fixture(Path(tmp))
            for case in cases:
                case['allowed_relations']=[['guard','guards','pay'],['guard','precedes','pay']]
                case['review'].update(required_scope_rationale='Both guard and operation source must reach the independent verifier.',
                    relation_inventory_rationale={
                        'guard|guards|pay':dict(rationale='The attached modifier checks sender before continuation.',support_keys=['guard','pay']),
                        'guard|precedes|pay':dict(rationale='The modifier require executes before the attached function body.',support_keys=['guard','pay'])})
            self.save(args,cases,admitted)
            script=PROJECT_ROOT/'scripts/training' / 'prepare_evidence_rl.py'
            result=subprocess.run([sys.executable,str(script),'--root',str(args['root']),
                '--annotations',str(args['annotations'][0]),'--admitted',str(args['admitted']),
                '--coverage',str(args['coverage']),'--output',str(args['output']),
                '--task-mode','packet'],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            manifest=json.loads((args['output']/'manifest.json').read_text())
            self.assertEqual(manifest['task_mode'],'packet')
            self.assertEqual(manifest['protocol'],'source_packet_v4')
            self.assertIn('independent verifier',manifest['scope'])
            self.assertIn('source_completion_v2',manifest['metric_comparability'])
            self.assertEqual(manifest['counts']['variant_counts'],
                             {'organize':12,'retrieve':12,'unavailable':12})
            for receipt in manifest['implementation_files']:
                self.assertEqual(receipt['sha256'],digest(Path(receipt['path'])))
            environment=importlib.import_module('contract_evidence.learning.evidence_completion')
            for split in ('train','validation','test'):
                rows=[json.loads(line) for line in (args['output']/f'{split}.jsonl').read_text().splitlines()]
                self.assertEqual(digest(args['output']/f'{split}.jsonl'),manifest['outputs'][split]['sha256'])
                for episode in rows:
                    self.assertEqual(episode['reward_version'],'source_packet_v4')
                    state=environment.reset(episode)
                    prompt=json.dumps(environment.build_messages(episode,state))
                    for secret in ('private-case','private-review-sentinel','target_action','source_sha256',
                                   'source_record_id','required_ids','required_relations','allowed_relations','relation_supports'):
                        self.assertNotIn(secret,prompt)
                    for decision in environment.demonstration(episode,root=args['root']):
                        state=environment.step(episode,state,json.dumps(decision['action']),root=args['root'])
                    self.assertTrue(environment.score_state(episode,state)['exact'])
                    if episode['variant']=='organize':
                        edge=next(edge for edge in episode['allowed_relations'] if edge['relation']=='precedes')
                        alternative=dict(evidence=episode['required_ids'],relations=[edge],requests=[],status='ready',missing=[])
                        final=environment.step(episode,environment.reset(episode),json.dumps(alternative),root=args['root'])
                        self.assertTrue(environment.score_state(episode,final)['exact'])
                        alternative['evidence']=[edge['to']]
                        final=environment.step(episode,environment.reset(episode),json.dumps(alternative),root=args['root'])
                        self.assertFalse(environment.score_state(episode,final)['exact'])
                        self.assertLess(environment.score_state(episode,final)['reward'],0)

    def test_explicit_legacy_packet_builder_keeps_v3_manifest_contract(self):
        environment=importlib.import_module('contract_evidence.learning.evidence_completion')
        original_builder=environment.build_packet_episodes
        with tempfile.TemporaryDirectory() as tmp:
            args,cases,admitted=self.fixture(Path(tmp))
            for case in cases:
                case['allowed_relations']=copy.deepcopy(case['relation'])
                case['review'].update(required_scope_rationale='Both premises are required.',
                    relation_inventory_rationale={'guard|guards|pay':dict(
                        rationale='An attached modifier gates the function.',support_keys=['guard','pay'])})
            self.save(args,cases,admitted)
            args['task_mode']='packet'
            def legacy_builder(case, **kwargs):
                return original_builder(case,reward_version='source_packet_v3',**kwargs)
            with patch.object(environment,'build_packet_episodes',side_effect=legacy_builder):
                manifest=module().prepare_dataset(**args)
            self.assertEqual(manifest['protocol'],'source_packet_v3')
            self.assertEqual(manifest['schema'],'elsa-frozen-source-packets-v3')
            self.assertNotIn('relation_adjudication',manifest)

    def test_packet_v4_freeze_records_reviewed_inventory_and_pending_reward_contract(self):
        # The prepare entrypoint must not silently retain the v3 false-negative
        # interpretation after its environment has emitted adjudication-aware rows.
        environment=importlib.import_module('contract_evidence.learning.evidence_completion')
        original_builder=environment.build_packet_episodes
        with tempfile.TemporaryDirectory() as tmp:
            args,cases,admitted=self.fixture(Path(tmp))
            for case in cases:
                case['allowed_relations']=[['guard','guards','pay']]
                case['rejected_relations']=[['pay','guards','guard']]
                case['review'].update(required_scope_rationale='Both source premises are required.',
                    relation_inventory_rationale={'guard|guards|pay':dict(
                        rationale='The attached modifier guards the body.',support_keys=['guard','pay'])},
                    relation_rejection_rationale={'pay|guards|guard':dict(
                        rationale='The later transfer cannot guard the earlier modifier.',
                        support_keys=['pay','guard'],source_path=case['source_path'],
                        source_sha256=case['source_sha256'],
                        source_basis=copy.deepcopy(case['evidence_spans'][:2]))})
            self.save(args,cases,admitted)
            args['task_mode']='packet'
            def v4_builder(case, **kwargs):
                episodes=original_builder(case,**kwargs)
                for episode in episodes:
                    episode['reward_version']='source_packet_v4'
                    guard=episode['required_relations'][0]['from']
                    pay=episode['required_relations'][0]['to']
                    episode['rejected_relations']=[{'from':pay,'relation':'guards','to':guard}]
                return episodes
            with patch.object(environment,'build_packet_episodes',side_effect=v4_builder):
                manifest=module().prepare_dataset(**args)
            self.assertEqual(manifest['protocol'],'source_packet_v4')
            self.assertEqual(manifest['schema'],'elsa-frozen-source-packets-v4')
            policy=manifest['relation_adjudication']
            self.assertEqual(policy['unlisted_terminal_reward'],
                             dict(reward_verified=False,requires_adjudication=True,reward=0.0))
            self.assertEqual(policy['unverified_group_policy'],'skip_entire_grpo_group')
            self.assertIn('not source-falsified',policy['unlisted_relation_meaning'])
            self.assertEqual(policy['negative_witness_policy'],
                dict(all_supports_actually_visible=True,actor_selection_required=False,
                     unseen_negative_witness='pending_adjudication'))
            self.assertEqual(policy['counts'],dict(annotated_allowed_relations=12,
                annotated_rejected_relations=12,eligible_allowed_relations=12,
                eligible_rejected_relations=12,episode_allowed_relation_entries=36,
                episode_rejected_relation_entries=36))
            self.assertIn('source_packet_v3',manifest['metric_comparability'])
            for split in ('train','validation','test'):
                for line in (args['output']/f'{split}.jsonl').read_text().splitlines():
                    episode=json.loads(line)
                    prompt=json.dumps(environment.build_messages(episode,environment.reset(episode)))
                    for private in ('rejected_relations','rejected_relation_supports','relation_rejection_rationale',
                                    'private-review-sentinel','source_basis'):
                        self.assertNotIn(private,prompt)

    def test_packet_protocol_mixture_fails_before_writing_any_output(self):
        environment=importlib.import_module('contract_evidence.learning.evidence_completion')
        original_builder=environment.build_packet_episodes
        with tempfile.TemporaryDirectory() as tmp:
            args,cases,admitted=self.fixture(Path(tmp))
            for case in cases:
                case['allowed_relations']=copy.deepcopy(case['relation'])
                case['review'].update(required_scope_rationale='Both premises are required.',
                    relation_inventory_rationale={'guard|guards|pay':dict(
                        rationale='An attached modifier gates the function.',support_keys=['guard','pay'])})
            self.save(args,cases,admitted)
            args['task_mode']='packet'
            def mixed_builder(case, **kwargs):
                episodes=original_builder(case,**kwargs)
                for index,episode in enumerate(episodes):
                    episode['reward_version']='source_packet_v3' if index==0 else 'source_packet_v4'
                return episodes
            with patch.object(environment,'build_packet_episodes',side_effect=mixed_builder):
                with self.assertRaisesRegex(ValueError,'same packet protocol'):
                    module().prepare_dataset(**args)
            self.assertFalse(args['output'].exists())


if __name__ == '__main__': unittest.main()
