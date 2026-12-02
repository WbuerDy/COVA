"""Cross-module contracts for uncertainty, scope context and structural hypotheses."""
import copy
import unittest
from contract_evidence.collection.candidates import align_candidates
from tests.collection.test_semantic_alignment import compiled, report, CALL_SOURCE


class ExpansionIntegrationTests(unittest.TestCase):
    def test_uncertain_overlap_preserves_sinks_without_consensus(self):
        source='contract C { function f(address a,address b) public { a.call(""); b.call(""); } }'
        value=compiled(source,[report(source,'a',lines=[1]),report(source,'b','mythril',lines=[1])])
        result=align_candidates(value)['semantic_alignment']
        groups=[g for g in result['groups'] if g['record_ids']]
        self.assertEqual(len(groups),2)
        self.assertTrue(all(g['classification']=='conflict' and g['consensus_vote_count']==0 for g in groups))
        self.assertTrue(all(g['independent_tool_count']==2 and not g['precise_anchor']['ranges'] for g in groups))
        self.assertTrue(all(g['evidence_slice']['segments'] for g in groups))
        self.assertEqual(len({s for g in groups for s in g['sink_ids']}),2)

    def test_context_dedup_preserves_original_lines_and_scope(self):
        source='''contract C {
 function f(address a) public {
  uint x=1;
  a.call("");
 }
}'''
        reports=[report(source,'a',category='unknown',lines=[2],detector='unreviewed'),
                 report(source,'b',category='unknown',lines=[3],detector='unreviewed')]
        # Both coordinates verify the same function; an unknown category may
        # associate its complete sink inventory while retaining uncertainty.
        reports[1]['lines']=[2]
        result=align_candidates(compiled(source,reports))['semantic_alignment']
        group=next(g for g in result['groups'] if 'a' in g['record_ids'])
        self.assertEqual(group['record_ids'],['a','b'])
        self.assertEqual(group['report_multiplicity'],2)
        self.assertEqual(group['reported_lines'],[2])
        self.assertEqual(group['independent_tool_count'],1)
        self.assertFalse(group['counts_for_consensus'])
        self.assertTrue(group['core_anchor']['ranges'])
        self.assertEqual([source[n['start']:n['end']] for n in group['anchor_nodes']], ['a.call("")'])
        self.assertFalse(group['native_precise_anchor']['ranges'])
        self.assertEqual(group['consensus_vote_count'],0)
        self.assertTrue(all(s['is_expanded'] and s['category_agnostic'] and s['is_ambiguous_expansion']
                            for s in group['initial_sites']))
        self.assertEqual(group['opaque_tier'],'HIGH')
        self.assertFalse(group['context_seed_nodes'])
        self.assertEqual(group['report_audit'], [dict(report_id=r,reported_lines=[2],
            reasons=['verified_high_function_sink_inventory']) for r in ('a','b')])
        self.assertTrue(group['evidence_slice']['segments'])

    def test_exact_noise_registry_and_security_precedence(self):
        source='contract C {\n function f() public view returns(uint){\nreturn block.timestamp;\n} }'
        for category,detector,tier in [('unknown','naming-convention','NOISE'),('SWC-116','naming-convention','HIGH'),('unknown','my-gas-style-rule','HIGH')]:
            with self.subTest(category=category,detector=detector):
                result=align_candidates(compiled(source,[report(source,'a',category=category,lines=[2],detector=detector)]))
                group=next(g for g in result['semantic_alignment']['groups'] if g['record_ids'])
                self.assertEqual(group['opaque_tier'],tier)
                if tier=='NOISE':
                    self.assertEqual(group['routing_policy']['status'],'ARCHIVE_ONLY')
                    self.assertEqual(group['routing_policy']['samples'],0)
                    self.assertIsNone(group['evidence_slice'])
                    self.assertEqual(result['candidates'],[])

    def test_failed_run_retains_valid_alert_and_separate_boundary(self):
        value=compiled(CALL_SOURCE,[report(CALL_SOURCE,'r',quote='recipientCanary.call(\n   ""\n  )',tool_run_id='run')],
                       tool_runs=[dict(id='run',tool='slither',status='failed',scope=dict(files=['contract.sol']))])
        alignment=align_candidates(value)['semantic_alignment']
        group=next(g for g in alignment['groups'] if g['record_ids'])
        self.assertEqual(group['classification'],'single_tool')
        self.assertEqual(len(alignment['coverage_markers']),1)
        self.assertTrue(group['coverage_marker_ids'])
        self.assertGreater(alignment['unresolved_gap_count'],0)
        self.assertEqual(group['consensus_vote_count'],1)

    def test_blind_rules_registered_and_native_definite_coverage_suppresses(self):
        value=compiled(CALL_SOURCE)
        alignment=align_candidates(value)['semantic_alignment']
        blind=[g for g in alignment['groups'] if g['classification']=='blind_spot']
        self.assertTrue(blind)
        registry={f['id'] for f in alignment['opaque_regions']}
        self.assertTrue(all(f['feature_id'] in registry for g in blind for f in g['blind_feature_links']))
        self.assertTrue(any('SWC-104' in g['candidate_swc_hypotheses'] for g in blind))
        value['evidence']=[report(CALL_SOURCE,'a',quote='recipientCanary.call(\n   ""\n  )')]
        covered=align_candidates(value)['semantic_alignment']
        self.assertFalse(any(g['classification']=='blind_spot' for g in covered['groups']))
        self.assertEqual(covered['unresolved_gap_count'],0)
        self.assertTrue(covered['opaque_regions'])

    def test_positive_integer_expansion_policy(self):
        value=compiled(CALL_SOURCE)
        self.assertEqual(align_candidates(value,max_ambiguity_sinks=2)['semantic_alignment']['max_ambiguity_sinks'],2)
        for cap in (True,0,-1,1.5,'2'):
            with self.subTest(cap=cap),self.assertRaises(ValueError):align_candidates(value,max_ambiguity_sinks=cap)

    def test_context_key_separates_tool_rule_scope_and_unverified_owner(self):
        source='''contract C {
 function f(address a) public {
 a.call("");
 }
 function g(address a) public {
 a.call("");
 }
}'''
        rows=[report(source,'a',category='unknown',lines=[2],detector='rule-a'),
              report(source,'same',category='unknown',lines=[2],detector='rule-a'),
              report(source,'rule',category='unknown',lines=[2],detector='rule-b'),
              report(source,'tool','mythril','unknown',lines=[2],detector='rule-a'),
              report(source,'scope',category='unknown',lines=[5],detector='rule-a'),
              report(source,'missing1',category='unknown',detector='rule-a'),
              report(source,'missing2',category='unknown',detector='rule-a')]
        groups=align_candidates(compiled(source,rows))['semantic_alignment']['groups']
        memberships={tuple(g['record_ids']) for g in groups if g['record_ids']}
        self.assertEqual(memberships,{('a','rule','same','tool'),('scope',),('missing1','missing2')})
        associated=next(g for g in groups if 'a' in g['record_ids'])
        self.assertEqual(associated['consensus_vote_count'],0)
        self.assertFalse(associated['native_precise_anchor']['ranges'])
        self.assertEqual(associated['opaque_tier'],'HIGH')
        self.assertTrue(all(s['category_agnostic'] and s['is_ambiguous_expansion']
                            for s in associated['initial_sites']))
        self.assertEqual({n['function_ast_id'] for n in associated['anchor_nodes']},
                         {associated['scope_contexts'][0]['function_ast_id']})
        # With no compiler-bound owner, otherwise-identical reports stay separate.
        unknown=align_candidates(dict(source=source,evidence=rows[-2:]))['semantic_alignment']['groups']
        self.assertEqual({tuple(g['record_ids']) for g in unknown},{('missing1',),('missing2',)})

    def test_exact_noise_never_suppresses_real_blind_rule(self):
        value=compiled(CALL_SOURCE,[report(CALL_SOURCE,'style',category='unknown',
                       quote='recipientCanary.call(\n   ""\n  )',detector='naming-convention')])
        result=align_candidates(value)
        self.assertEqual(result['candidates'],[])
        self.assertEqual(len(result['archived_candidates']),1)
        groups=result['semantic_alignment']['groups']
        self.assertEqual(sum(g['opaque_tier']=='NOISE' for g in groups),1)
        self.assertEqual(sum(g['classification']=='blind_spot' for g in groups),1)
        self.assertEqual(result['semantic_alignment']['unresolved_gap_count'],1)

    def test_harmless_readonly_is_verified_and_known_security_never_erased(self):
        source='''contract C {
 function f() public pure returns(uint) {
 return 1;
 }
}'''
        row=report(source,'r',category='unknown',lines=[2],detector='unreviewed')
        compiled_value=compiled(source,[row])
        self.assertEqual(align_candidates(compiled_value)['semantic_alignment']['groups'][0]['opaque_tier'],'NOISE')
        compiled_value['evidence'][0]['category']='SWC-109'
        self.assertEqual(align_candidates(compiled_value)['semantic_alignment']['groups'][0]['opaque_tier'],'HIGH')
        self.assertEqual(align_candidates(dict(source=source,evidence=[row]))['semantic_alignment']['groups'][0]['opaque_tier'],'HIGH')

    def test_one_hop_coverage_requires_real_directed_edge(self):
        from contract_evidence.collection.alignment_blind_spots import uncovered_partitions
        source='contract C { function f(address a,uint n) public {uint x=n;uint y=x;a.transfer(y);} }'
        aligned=align_candidates(compiled(source))
        graph=aligned['semantic_alignment']['graphs']['contract.sol']
        sink=next(n for n in graph['nodes'].values() if n['sink_kind'])
        hits=[dict(file='contract.sol',snapshot_id=sink['snapshot_id'],function_ast_id=sink['function_ast_id'],
                   rule_id='BS2',sink_id=sink['id'],feature_id='feature')]
        predecessors=[n for n in graph['nodes'] if any(e['source']==n and e['target']==sink['id'] for e in graph['edges'])]
        self.assertTrue(predecessors)
        def native(node,precise=True):
            return dict(classification='single_tool',opaque_tier=None,independent_tools=['slither'],
                        precise_anchor=dict(ranges=[dict(node_ids=[node])] if precise else []),
                        native_precise_anchor=dict(ranges=[dict(node_ids=[node])] if precise else []))
        self.assertEqual(uncovered_partitions(hits,[native(predecessors[0])],{'contract.sol':graph},3)[0],[])
        self.assertEqual(len(uncovered_partitions(hits,[native(predecessors[0],False)],{'contract.sol':graph},3)[0]),1)
        twohop=next(n for n in graph['nodes'] if any(e['source']==n and e['target'] in predecessors for e in graph['edges'])
                    and n not in predecessors and n != sink['id'])
        self.assertEqual(len(uncovered_partitions(hits,[native(twohop)],{'contract.sol':graph},3)[0]),1)

    def test_rule_grouping_is_complete_link_and_same_sink_unifies_rules(self):
        from contract_evidence.collection.alignment_blind_spots import uncovered_partitions
        graph=dict(nodes={name:dict(id=name,file='f',snapshot_id='s',function_ast_id=1,branches=[]) for name in 'abc'},
                   edges=[dict(id='ab',source='a',target='b',kind='data'),dict(id='bc',source='b',target='c',kind='data')])
        def hit(node,rule='BS1',fn=1):return dict(file='f',snapshot_id='s',function_ast_id=fn,rule_id=rule,sink_id=node,feature_id=node+rule)
        parts,_=uncovered_partitions([hit('a'),hit('b'),hit('c')],[],{'f':graph},1)
        self.assertEqual([len(p) for p in parts],[2,1])
        self.assertEqual(len(uncovered_partitions([hit('a'),hit('b','BS2')],[],{'f':graph},3)[0]),2)
        self.assertEqual(len(uncovered_partitions([hit('a'),hit('a','BS2')],[],{'f':graph},0)[0]),1)
        self.assertEqual(len(uncovered_partitions([hit('a'),hit('b',fn=2)],[],{'f':graph},3)[0]),2)

    def test_boundary_without_candidates_is_preserved(self):
        result=align_candidates(compiled('contract C {}',tool_runs=[dict(id='run',tool='mythril',status='timeout')]))
        alignment=result['semantic_alignment']
        self.assertEqual(result['candidates'],[])
        self.assertEqual(alignment['groups'],[])
        self.assertEqual(alignment['coverage_markers'][0]['observation'],'TIMEOUT')
        self.assertEqual(alignment['unresolved_gap_count'],1)

    def test_registry_legacy_and_new_same_sink_is_one_structural_group(self):
        source='contract C { function f(bytes data) public {address(8).call(data);} }'
        alignment=align_candidates(compiled(source))['semantic_alignment']
        self.assertEqual(len(alignment['groups']),1)
        group=alignment['groups'][0]
        self.assertEqual({f['kind'] for f in group['opaque_features']},{'cryptographic_precompile','structure_bs1'})
        self.assertEqual(group['candidate_swc_hypotheses'],['SWC-104'])
        self.assertTrue(group['evidence_slice']['segments'])

    def test_public_precision_and_coverage_schema_rejects_tamper(self):
        import json
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence,validate_packet
        from tests.evidence.model.test_semantic_alignment_packet import LABELS
        value=compiled(CALL_SOURCE,[report(CALL_SOURCE,'PrivateNativeReport',lines=[3])],
                       tool_runs=[dict(id='private-run',tool='mythril',status='timeout')])
        packet=prepare_evidence(value,LABELS)['packet']
        validate_packet(packet)
        self.assertNotIn('PrivateNativeReport',json.dumps(packet))
        self.assertNotIn('recipientCanary',json.dumps(packet))
        self.assertTrue(packet['semantic_alignment']['coverage_markers'])
        changes=[lambda p:p['semantic_alignment'].update(max_ambiguity_sinks=True),
                 lambda p:p['semantic_alignment']['groups'][0].update(consensus_vote_count=True),
                 lambda p:p['semantic_alignment']['groups'][0].update(counts_for_consensus=1),
                 lambda p:p['semantic_alignment']['groups'][0].update(coverage_marker_ids=['B999999']),
                 lambda p:p['semantic_alignment']['groups'][0].update(association_precisions=['arbitrary']),
                 lambda p:p['coverage'].update(unresolved_gap_count=0),
                 lambda p:p['semantic_alignment']['coverage_markers'][0].update(source='private')]
        for change in changes:
            with self.subTest(change=change):
                altered=copy.deepcopy(packet);change(altered)
                with self.assertRaises(ValueError):validate_packet(altered)

    def test_reverse_positive_one_hop_effect_coverage_is_definite(self):
        from contract_evidence.collection.alignment_blind_spots import uncovered_partitions
        graph=dict(nodes={name:dict(id=name,file='f',snapshot_id='s',function_ast_id=1,branches=[]) for name in ('call','write','later')},
                   edges=[dict(id='effect',source='call',target='write',kind='effect'),dict(id='later',source='write',target='later',kind='data')])
        hit=dict(file='f',snapshot_id='s',function_ast_id=1,rule_id='BS2',sink_id='call',feature_id='feature')
        def group(node):return dict(classification='single_tool',opaque_tier=None,independent_tools=['slither'],precise_anchor=dict(ranges=[dict(node_ids=[node])]),
                                   native_precise_anchor=dict(ranges=[dict(node_ids=[node])]))
        self.assertEqual(uncovered_partitions([hit],[group('write')],{'f':graph},3)[0],[])
        self.assertEqual(len(uncovered_partitions([hit],[group('later')],{'f':graph},3)[0]),1)

    def test_exact_event_constant_and_interface_are_harmless_context(self):
        cases=[('contract C { event E(uint n); }','event E(uint n)','0.4.26'),
               ('contract C { uint constant X=1; }','uint constant X=1','0.4.26'),
               ('pragma solidity ^0.8.0; interface I {function f() external;}','interface I {function f() external;}','0.8.28')]
        for source,quote,version in cases:
            with self.subTest(quote=quote):
                value=compiled(source,[report(source,'r',category='unknown',quote=quote)],version=version)
                group=align_candidates(value)['semantic_alignment']['groups'][0]
                self.assertEqual(group['opaque_tier'],'NOISE')
                self.assertEqual(group['routing_policy']['samples'],0)
                value['evidence'][0]['category']='SWC-109'
                self.assertEqual(align_candidates(value)['semantic_alignment']['groups'][0]['opaque_tier'],'HIGH')

    def test_mixed_line_cannot_borrow_harmless_declaration(self):
        source='contract C { event E(uint n); function f(address a) public {a.call("");} }'
        row=report(source,'r',category='unknown',lines=[1])
        group=next(g for g in align_candidates(compiled(source,[row]))['semantic_alignment']['groups'] if g['record_ids'])
        self.assertEqual(group['opaque_tier'],'HIGH')

    def test_uncertain_native_and_structural_same_sink_are_one_pending_candidate(self):
        source='contract C { function f(address a,address b) public {a.call("");b.call("");} }'
        value=compiled(source,[report(source,'s',lines=[1]),report(source,'m','mythril',lines=[1])])
        alignment=align_candidates(value)['semantic_alignment']
        self.assertEqual(len(alignment['groups']),2)
        self.assertEqual(alignment['unresolved_gap_count'],2)
        for group in alignment['groups']:
            self.assertEqual(group['classification'],'conflict')
            self.assertTrue(group['structural_pending'])
            self.assertEqual(group['independent_tool_count'],2)
            self.assertEqual(group['consensus_vote_count'],0)
            self.assertEqual(group['candidate_swc_hypotheses'],['SWC-104','SWC-107'])
            self.assertEqual({f['kind'] for f in group['opaque_features']},{'structure_bs1'})
            self.assertIn(group['id'],alignment['pending_structural_candidate_ids'])

    def test_generated_and_structural_same_sink_augment_without_votes(self):
        value=compiled(CALL_SOURCE,[report(CALL_SOURCE,'generated','source_patterns',
                       quote='recipientCanary.call(\n   ""\n  )')])
        alignment=align_candidates(value)['semantic_alignment']
        self.assertEqual(len(alignment['groups']),1)
        group=alignment['groups'][0]
        self.assertEqual(group['classification'],'opaque')
        self.assertTrue(group['structural_pending'])
        self.assertEqual(group['independent_tools'],[])
        self.assertEqual(group['consensus_vote_count'],0)
        self.assertEqual(group['candidate_swc_hypotheses'],['SWC-104','SWC-107'])
        self.assertEqual(alignment['unresolved_gap_count'],1)
