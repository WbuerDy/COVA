"""Evidence policy must cite source facts, preserve guards and request real gaps."""
import copy
import importlib
import json
from pathlib import Path
import tempfile
import unittest
import hashlib


def module():
    try:
        return importlib.import_module('contract_evidence.learning.evidence_rl')
    except ModuleNotFoundError:
        raise AssertionError('Evidence reward and episode builder are missing')


SOURCE = ('contract Bank {\n'
          'modifier ownerOnly() { require(msg.sender == owner); _; }\n'
          'function pay() external ownerOnly { payable(msg.sender).transfer(1); }\n'
          'function unrelated() external view returns(uint) { return 10; }\n'
          '}\n')


def annotation(root):
    path = root / 'source.sol'
    path.write_text(SOURCE)
    lines = SOURCE.splitlines()
    return dict(case_id='private-label', source_record_id='source-1', source_path='source.sol',
                source_sha256=hashlib.sha256(SOURCE.encode()).hexdigest(), project_id='repo/bank',
                family='access_control', claim_true='pay applies the sender equality check in ownerOnly.',
                claim_false='pay bypasses the sender equality check in ownerOnly.',
                evidence_spans=[dict(key=k, start_line=n, end_line=n, quote=lines[n-1])
                                for k,n in [('guard',2),('operation',3),('other',4)]],
                required_keys=['guard','operation'], relation=[['guard','guards','operation']],
                missing_key='operation', review=dict(rationale='Source review; no claim about initialization.'))


class EvidenceRLTests(unittest.TestCase):
    def make_episodes(self, root):
        return module().build_episodes(annotation(root), root=root, split='train',
                                       split_group='bank-project', seed=29)

    def test_source_hash_and_exact_lines_are_verified_before_examples(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); case=annotation(root)
            case['evidence_spans'][0]['quote']='require(true);'
            with self.assertRaisesRegex(ValueError,'quote'):
                module().validate_annotation(case, root)
            case=annotation(root); (root/'source.sol').write_text(SOURCE+'// changed\n')
            with self.assertRaisesRegex(ValueError,'hash'):
                module().validate_annotation(case, root)

    def test_overlapping_spans_and_missing_nondecisive_key_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); case=annotation(root)
            case['evidence_spans'][2]=dict(case['evidence_spans'][0],key='other')
            with self.assertRaisesRegex(ValueError,'overlap'):
                module().validate_annotation(case,root)
            case=annotation(root); case['missing_key']='other'
            with self.assertRaisesRegex(ValueError,'required'):
                module().validate_annotation(case,root)

    def test_balanced_states_have_equal_missing_count_and_no_hidden_targets_in_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows=self.make_episodes(Path(tmp))
            self.assertEqual({r['target_action']['assessment'] for r in rows},
                             {'supported','refuted','insufficient'})
            for r in rows:
                messages=module().build_messages(r)
                user=messages[-1]['content']
                self.assertNotIn('private-label',user)
                self.assertNotIn('source.sol',user)
                self.assertNotIn('required_keys',user)
                self.assertNotIn('target_action',user)
                self.assertEqual(sum(not x['available'] for x in r['observation']['evidence']),1)
                for x in r['observation']['evidence']:
                    if not x['available']:
                        self.assertNotIn('code',x)
                self.assertEqual(module().score_action(r,json.dumps(r['target_action']))['reward'],1.0)

    def test_guessing_correct_assessment_without_evidence_is_not_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            row=self.make_episodes(Path(tmp))[0]
            a=copy.deepcopy(row['target_action']);a['evidence']=[];a['relations']=[]
            score=module().score_action(row,json.dumps(a))
            self.assertFalse(score['exact']);self.assertLess(score['reward'],.6)

    def test_omitting_guard_or_making_up_relation_is_penalized(self):
        with tempfile.TemporaryDirectory() as tmp:
            row=self.make_episodes(Path(tmp))[0]; a=copy.deepcopy(row['target_action'])
            a['evidence']=a['evidence'][1:];a['relations']=[]
            score=module().score_action(row,json.dumps(a))
            self.assertGreater(score['required_omissions'],0);self.assertLess(score['reward'],.8)
            a=copy.deepcopy(row['target_action']);a['relations'][0]['relation']='precedes'
            score=module().score_action(row,json.dumps(a))
            self.assertGreater(score['unsupported_references'],0);self.assertLess(score['reward'],.8)

    def test_unavailable_citations_and_unknown_ids_do_not_earn_credit(self):
        with tempfile.TemporaryDirectory() as tmp:
            row=self.make_episodes(Path(tmp))[0];a=copy.deepcopy(row['target_action'])
            a['evidence'].append('invented')
            self.assertLess(module().score_action(row,json.dumps(a))['reward'],.8)
            a['evidence'][-1]=next(e['id'] for e in row['observation']['evidence'] if not e['available'])
            self.assertLess(module().score_action(row,json.dumps(a))['reward'],.8)

    def test_unknown_requires_exact_missing_dependency_not_blanket_abstention(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows=self.make_episodes(Path(tmp));row=rows[2]
            a=copy.deepcopy(row['target_action']);a['expand']=[]
            score=module().score_action(row,json.dumps(a));self.assertFalse(score['exact'])
            self.assertLess(score['reward'],.8)
            a=copy.deepcopy(row['target_action']);a['assessment']='supported'
            self.assertLessEqual(module().score_action(row,json.dumps(a))['reward'],.25)

    def test_order_equivalence_strict_json_and_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            row=self.make_episodes(Path(tmp))[0];a=copy.deepcopy(row['target_action'])
            a['evidence'].reverse();a['relations'].reverse()
            self.assertTrue(module().score_action(row,json.dumps(a))['exact'])
            for text in ['garbage','{}','{"assessment":"supported","assessment":"refuted"}',
                         json.dumps(dict(a,extra='hidden'))]:
                score=module().score_action(row,text)
                self.assertFalse(score['schema_valid']);self.assertEqual(score['reward'],-1.0)

    def test_project_groups_and_repair_cases_never_split(self):
        cases=[]
        for i in range(10):
            for j in range(2):
                cases.append(dict(case_id=f'{i}-{j}', split_group=f'group-{i}',
                                  family='access_control' if i<5 else 'arithmetic'))
        assignment=module().assign_case_splits(cases, seed=42)
        self.assertEqual(set(assignment.values()),{'train','validation','test'})
        for i in range(10): self.assertEqual(assignment[f'{i}-0'],assignment[f'{i}-1'])
        self.assertEqual(assignment,module().assign_case_splits(list(reversed(cases)),seed=42))
        self.assertEqual({c['family'] for c in cases if assignment[c['case_id']]=='train'},
                         {'access_control','arithmetic'})


if __name__ == '__main__': unittest.main()
