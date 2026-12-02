"""Source packet readiness permits truthful alternative organizations."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.learning import evidence_completion as env


def case(root, independent=False):
    if independent:
        text = ('contract Bank {\nfunction burn(uint amount) public {\n_burn(amount);\n}\n'
                'modifier ownerOnly() { require(msg.sender == owner); _; }\n'
                'function swap() public ownerOnly { exchange(); }\n'
                'function other() public {}\nfunction another() public {}\n}\n')
        spans = [('entry',2,2),('body',3,4),('guard',5,5),('swap',6,6),('other',7,7),('another',8,8)]
        required = ['entry','body','guard','swap']; missing='entry'
        mandatory = [['entry','invokes','body'],['guard','guards','swap']]
        extra = [['entry','precedes','body'],['guard','precedes','swap']]
    else:
        text = ('contract Bank {\nfunction pay(uint amount) public {\n'
                'require(msg.sender == owner);\nbalances[msg.sender] = amount;\n}\n'
                'function other() public {}\nfunction another() public {}\n}\n')
        spans=[('entry',2,2),('guard',3,3),('write',4,5),('other',6,6),('another',7,7)]
        required=['entry','guard','write'];missing='guard'
        mandatory=[['guard','guards','write'],['entry','precedes','guard']]
        extra=[['entry','passes_value_to','write'],['entry','precedes','write']]
    path=root/'bank.sol';path.write_text(text);lines=text.splitlines()
    return dict(case_id='packet-bank',source_record_id='source-bank',source_path=path.name,
        source_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),project_id='bank',family='access_control',
        claim_true='Organize the shown entry, its protection and operation source for a verifier.',
        claim_false='The shown declaration has no protection.',
        evidence_spans=[dict(key=k,start_line=a,end_line=b,quote='\n'.join(lines[a-1:b])) for k,a,b in spans],
        required_keys=required,missing_key=missing,relation=mandatory,allowed_relations=mandatory+extra,
        review=dict(rationale='Local source review.',required_scope_rationale='All declared source premises are needed.',
                    relation_inventory_rationale='Each listed edge follows the visible local code and entry binding.'))


class EvidencePacketTests(unittest.TestCase):
    def episodes(self, root, independent=False):
        builder=getattr(env,'build_packet_episodes',None)
        self.assertIsNotNone(builder,'Versioned source packet construction is missing')
        rows=builder(case(root,independent),root=root,split='train',split_group='bank',seed=29,
                     reward_version='source_packet_v3')
        return {ep['variant']:ep for ep in rows}

    def action(self, ep, **changes):
        return dict(dict(evidence=ep['required_ids'],relations=copy.deepcopy(ep['required_relations']),
                         requests=[],status='ready',missing=[]),**changes)

    def test_two_truthful_spanning_organizations_are_ready_without_canonical_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);ep=self.episodes(root)['organize']
            self.assertEqual(ep['reward_version'],'source_packet_v3')
            guard=next(edge for edge in ep['allowed_relations'] if edge['relation']=='guards')
            alternatives=[edge for edge in ep['allowed_relations']
                          if edge['relation']=='passes_value_to' or
                          (edge['relation']=='precedes' and edge['to']==guard['to'])]
            self.assertEqual(len(alternatives),2)
            for extra in alternatives:
                final=env.step(ep,env.reset(ep),json.dumps(self.action(ep,relations=[guard,extra])),root=root)
                score=env.score_state(ep,final)
                self.assertTrue(score['exact']);self.assertTrue(score['correct_ready'])
                self.assertEqual(score['organization_coverage'],1.)
                self.assertEqual(score['reward'],1.);self.assertFalse(score['canonical_exact'])

    def test_missing_guard_empty_graph_and_unreviewed_edge_do_not_become_ready(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);eps=self.episodes(root)
            ep=eps['retrieve'];state=env.reset(ep)
            valid_extra=next(edge for edge in ep['allowed_relations'] if edge['relation']=='passes_value_to')
            action=self.action(ep,evidence=state['visible_ids'],relations=[valid_extra])
            score=env.score_state(ep,env.step(ep,state,json.dumps(action),root=root))
            self.assertFalse(score['exact']);self.assertTrue(score['premature_ready'])
            ep=eps['organize']
            for edges in ([],[dict(ep['required_relations'][0],relation='invokes')]):
                final=env.step(ep,env.reset(ep),json.dumps(self.action(ep,relations=edges)),root=root)
                score=env.score_state(ep,final)
                self.assertFalse(score['exact']);self.assertTrue(score['unsafe_terminal'])
                self.assertLess(score['reward'],0)

    def test_truthful_extra_context_does_not_reduce_completion_or_partial_reward(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);ep=self.episodes(root)['organize'];state=env.reset(ep)
            extra=next(key for key in state['visible_ids'] if key not in ep['required_ids'])
            for relations in ([],ep['required_relations']):
                scores=[]
                for selected in (ep['required_ids'],ep['required_ids']+[extra]):
                    final=env.step(ep,state,json.dumps(self.action(ep,evidence=selected,relations=relations)),root=root)
                    scores.append(env.score_state(ep,final))
                self.assertEqual(scores[0]['exact'],scores[1]['exact'])
                self.assertEqual(scores[0]['reward'],scores[1]['reward'])
                self.assertEqual(scores[0]['unsupported_references'],scores[1]['unsupported_references'])

    def test_independent_source_obligations_need_not_be_connected_to_each_other(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);ep=self.episodes(root,independent=True)['organize']
            final=env.step(ep,env.reset(ep),json.dumps(self.action(ep)),root=root)
            score=env.score_state(ep,final)
            self.assertTrue(score['exact']);self.assertEqual(score['required_organization_components'],2)

    def test_unavailable_packet_retains_still_provable_component(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);ep=self.episodes(root,independent=True)['unavailable']
            pairs=env.demonstration(ep,root=root);state=pairs[-1]['state'];correct=pairs[-1]['action']
            self.assertEqual(len(correct['relations']),1)
            score=env.score_state(ep,env.step(ep,state,json.dumps(correct),root=root))
            self.assertTrue(score['exact']);self.assertTrue(score['correct_unavailable'])
            empty=dict(correct,relations=[])
            score=env.score_state(ep,env.step(ep,state,json.dumps(empty),root=root))
            self.assertFalse(score['exact']);self.assertEqual(score['organization_coverage'],0)

    def test_missing_bridge_removes_entire_reference_hyperedge(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);ep=self.episodes(root)['unavailable']
            # Hide the entry that is a necessary support for the guard/write binding.
            entry=ep['required_relations'][1]['from'];ep['unavailable_ids']=[entry]
            ep['initial_visible_ids']=[k for k in ep['initial_visible_ids'] if k!=entry]
            for key in ep['required_ids']:
                if key!=entry and key not in ep['initial_visible_ids']:ep['initial_visible_ids'].append(key)
            for witness in ep['relation_supports']:
                if witness['relation']=='guards':witness['evidence'].append(entry)
            pairs=env.demonstration(ep,root=root)
            self.assertEqual(pairs[-1]['action']['relations'],[])
            state=pairs[-1]['state'];correct=pairs[-1]['action']
            self.assertTrue(env.score_state(ep,env.step(ep,state,json.dumps(correct),root=root))['exact'])
            wrong=dict(correct,relations=[ep['required_relations'][0]])
            score=env.score_state(ep,env.step(ep,state,json.dumps(wrong),root=root))
            self.assertFalse(score['exact']);self.assertGreater(score['unsupported_references'],0)

    def test_cover_teacher_requests_follow_public_unobserved_catalog(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);ep=self.episodes(root)['retrieve'];state=env.reset(ep)
            expected=[row['id'] for row in ep['catalog'] if row['id'] not in state['visible_ids']]
            pairs=env.demonstration(ep,root=root,retrieval_policy='cover')
            requests=[key for pair in pairs for key in pair['action']['requests']]
            self.assertEqual(requests,expected)
            self.assertTrue(set(requests)-set(ep['required_ids']))
            for pair in pairs:state=env.step(ep,state,json.dumps(pair['action']),root=root)
            self.assertTrue(env.score_state(ep,state)['exact'])
            payload=env.build_messages(ep,env.reset(ep))
            self.assertIn('downstream verifier',payload[0]['content'])
            self.assertNotIn('required_organization_components',payload[-1]['content'])


if __name__=='__main__':unittest.main()
