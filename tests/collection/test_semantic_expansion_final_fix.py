"""Final-review regressions using synthetic sources and cached local compilers."""
import copy
from pathlib import Path
import tempfile
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.evaluations.alignment_validation import validate_alignment_records
from contract_evidence.source.blind_spots import structure_blind_spots
from contract_evidence.source.evidence_slices import EvidenceSliceValidator, extract_evidence_slice
from contract_evidence.source.semantic_dependencies import build_semantic_graph
from contract_evidence.source.source_index import _ast_walk, _node_kind
from tests.collection.test_semantic_alignment import compiled, report
from tests.source.test_structure_blind_spots import program


class ArchivedTaxonomyTests(unittest.TestCase):
    def test_projection_preserves_complete_inventory_and_route_partition(self):
        source = 'contract C { uint stored; function f(uint n) public {stored=n+1;} }'
        noise = report(source, 'style', category='unknown', detector='naming-convention')
        boundary = report(source, 'boundary', category='SWC-101', bytecode_location={'pc': 0})
        active = report(source, 'active', category='SWC-101', quote='n+1')
        labels = ['solidifi_overflow_underflow', 'no_target']
        for reports in ([noise], [boundary], [noise, boundary], [active, noise], [active, boundary], [active, noise, boundary]):
            with self.subTest(reports=[r['id'] for r in reports]):
                value = compiled(source, reports)
                native = align_candidates(value)
                prepared = prepare_evidence(value, labels)
                validate_packet(prepared['packet'])
                aligned = prepared['audit']['aligned']
                archived = aligned['archived_candidates']
                routed = aligned['candidates']
                self.assertEqual({rid for c in archived for rid in c['record_ids']},
                                 {r['id'] if r['id']=='style' else next(e['record_id'] for e in aligned['alignment_audit'] if e['native_record_id']==r['id'])
                                  for r in reports if r['id']!='active'})
                self.assertEqual(len(routed), int(active in reports))
                self.assertEqual(set(aligned['archived_tool_matrix']), {c['id'] for c in archived})
                self.assertEqual(set(aligned['tool_matrix']), {c['id'] for c in routed})
                all_ids = {c['id'] for c in routed+archived}
                self.assertEqual({e['candidate_id'] for e in aligned['alignment_audit']}, all_ids)
                self.assertEqual({e['native_candidate_id'] for e in aligned['alignment_audit']},
                                 {c['id'] for c in native['candidates']+native['archived_candidates']})
                self.assertEqual({e['native_record_id'] for e in aligned['alignment_audit']}, {r['id'] for r in reports})
                self.assertTrue(all(set(g['candidate_ids']) <= all_ids for g in aligned['semantic_alignment']['groups']))
                self.assertEqual(set(aligned['semantic_alignment']['routed_candidate_ids']), {c['id'] for c in routed})
                self.assertEqual(prepared['audit']['original_reports'], value['evidence'])


class OptionalElseSliceTests(unittest.TestCase):
    def test_compact_null_else_handles_nonterminal_and_early_return(self):
        for prefix, role, status in [('if(n>0) {}', None, 'partial'),
                                     ('if(n>0) {return;}', 'early_exit_guard', 'complete')]:
            source = 'pragma solidity 0.4.26; contract C { function f(address a,uint n) public {'+prefix+' a.transfer(n);}}'
            for native in (False, True):
                with self.subTest(prefix=prefix, native=native):
                    value=compiled(source, [report(source,'r',category='SWC-105',quote='a.transfer(n)')] if native else [])
                    branch=next(n for n,_ in _ast_walk(value['compiler_ast']['files']['contract.sol']['ast']) if _node_kind(n)=='IfStatement')
                    self.assertIn('falseBody',branch)
                    self.assertIsNone(branch['falseBody'])
                    aligned=align_candidates(value)
                    group=next(g for g in aligned['semantic_alignment']['groups'] if g['sink_ids'])
                    sliced=group['evidence_slice']
                    self.assertEqual(sliced['guard_closure']['status'],status)
                    guards=[s for s in sliced['segments'] if s['role']=='early_exit_guard']
                    self.assertEqual(bool(guards),bool(role))
                    if guards:
                        self.assertEqual(guards[0]['quote'],'n>0')
                        self.assertEqual(guards[0]['witnesses'][0]['branch'],'false')
                    self.assertTrue(EvidenceSliceValidator(aligned['files']).validate(sliced,group['anchor_nodes'])['valid'])

    def test_lookalike_revert_does_not_establish_terminal_or_complete_closure(self):
        source='pragma solidity 0.4.26; contract C { function revert() internal {} function f(address a,uint n) public {if(n>0){revert();} a.transfer(n);}}'
        aligned=align_candidates(compiled(source,[report(source,'r',category='SWC-105',quote='a.transfer(n)')]))
        group=next(g for g in aligned['semantic_alignment']['groups'] if g['record_ids']==['r'])
        self.assertEqual(group['evidence_slice']['guard_closure']['status'],'partial')
        self.assertFalse([s for s in group['evidence_slice']['segments'] if s['role']=='early_exit_guard'])


class ContinuationControlTests(unittest.TestCase):
    def detect(self, body, legacy=False, members=''):
        index=program(body,legacy=legacy,members=members)
        graph=build_semantic_graph(index,'contract.sol')
        original=copy.deepcopy(graph)
        result=structure_blind_spots(index,'contract.sol',graph)
        self.assertEqual(graph,original,'Scalar control witnesses must not invent graph edges')
        return index,graph,result

    def test_terminating_arm_preserves_typed_control_for_origin_and_environment(self):
        for legacy in (False,True):
            for positive,negative,category in [('tx.origin==owner','tx.origin!=owner','SWC-115'),
                                               ('block.timestamp>n','block.timestamp<=n','SWC-116')]:
                _,_,baseline=self.detect('require('+positive+'); a.transfer(n);',legacy)
                self.assertTrue(any(category in h['swc_hypotheses'] for h in baseline['hits'] if h['rule_id']=='BS3'))
                for terminal in ('return;', 'throw;', 'revert();'):
                    for arm,condition,branch in [('true',positive,'if('+positive+'){}else{'+terminal+'}'),
                                                 ('false',negative,'if('+negative+'){'+terminal+'}else{}')]:
                        with self.subTest(legacy=legacy,category=category,terminal=terminal,arm=arm):
                            index,graph,result=self.detect(branch+' a.transfer(n);',legacy)
                            hits=[h for h in result['hits'] if h['rule_id']=='BS3' and category in h['swc_hypotheses']]
                            self.assertEqual(len(hits),1)
                            witness=next(w for w in hits[0]['witnesses'] if w['kind']=='structured_guard_controls_sink')
                            self.assertEqual((witness['guard_kind'],witness['arm']),('if',arm))
                            raw={n['id']:n for n,_ in _ast_walk(index['compiler_ast']['ast'])}
                            self.assertEqual(_node_kind(raw[witness['guard_ast_id']]),'BinaryOperation')
                            self.assertEqual(graph['nodes'][hits[0]['sink_id']]['ast_id'],witness['sink_ast_id'])
                            self.assertFalse([r for r in result['refusals'] if r['rule_id']=='BS3'])

    def test_continuation_control_reaches_state_write_but_both_live_branches_do_not(self):
        for legacy in (False,True):
            for body,expected in [('if(tx.origin!=owner){return;} stored=n;',True),
                                  ('if(tx.origin!=owner){}else{} a.transfer(n);',False),
                                  ('if(n>0){require(tx.origin==owner);}else{} a.transfer(n);',False)]:
                with self.subTest(legacy=legacy,body=body):
                    _,_,result=self.detect(body,legacy)
                    self.assertEqual(bool([h for h in result['hits'] if h['rule_id']=='BS3']),expected)

    def test_lookalike_helper_loop_and_join_remain_unknown(self):
        cases=[('if(tx.origin!=owner){revert();}else{} a.transfer(n);','function revert() internal {}'),
               ('while(tx.origin!=owner){} a.transfer(n);',''),
               ('bool flag; if(n>0){flag=block.timestamp>n;}else{flag=true;} if(flag){a.transfer(n);}','')]
        for body,members in cases:
            with self.subTest(body=body):
                _,_,result=self.detect(body,members=members)
                self.assertFalse([h for h in result['hits'] if h['rule_id']=='BS3'])
                self.assertTrue([r for r in result['refusals'] if r['rule_id']=='BS3'])

    def test_dead_arms_do_not_manufacture_continuations_or_overwrite_live_values(self):
        for legacy in (False,True):
            for terminal in ('return;','throw;','revert();'):
                with self.subTest(legacy=legacy,terminal=terminal):
                    _,_,result=self.detect('if(tx.origin==owner){'+terminal+'}else{'+terminal+'} a.transfer(n);',legacy)
                    self.assertFalse([h for h in result['hits'] if h['rule_id']=='BS3'])
            for branch in ('if(n>0){x=1;return;}else{}','if(n>0){}else{x=1;return;}'):
                with self.subTest(legacy=legacy,branch=branch):
                    _,_,result=self.detect('uint x=block.timestamp; '+branch+' if(x>n){a.transfer(n);}',legacy)
                    self.assertTrue([h for h in result['hits'] if h['rule_id']=='BS3' and 'SWC-116' in h['swc_hypotheses']])
                    self.assertFalse([r for r in result['refusals'] if r['rule_id']=='BS3'])


class SliceSeedProducerTests(unittest.TestCase):
    def test_seedless_high_keeps_pending_candidate_without_invalid_slice_or_credit(self):
        source='pragma solidity 0.4.26;\ncontract C {\nfunction f(uint n) public {\nuint x=n;\n}\n}'
        value=compiled(source,[report(source,'r',category='SWC-105')],id='c')
        aligned=align_candidates(value)
        group=aligned['semantic_alignment']['groups'][0]
        self.assertEqual(group['opaque_tier'],'HIGH')
        self.assertEqual(group['anchor_nodes'],[])
        self.assertFalse(group.get('slice_seed_nodes'))
        self.assertIsNone(group['evidence_slice'])
        self.assertIsNone(group['fallback_slice'])
        self.assertTrue(aligned['candidates'])
        self.assertEqual(group['routing_policy']['status'],'planned_only')
        self.assertTrue(group['routing_policy']['fallback_slice'])
        self.assertTrue(any(c['candidate_id']==group['id'] and c['status']=='pending' for c in aligned['semantic_alignment']['canonical_candidate_inventory']))
        with tempfile.TemporaryDirectory() as tmp:
            raw=Path(tmp)/'raw.sol'
            raw.write_text('// @vulnerable_at_lines: 5\n'+source)
            result=validate_alignment_records([dict(value,truth='SWC-105')],raw_manifest={'records':[{'id':'c','raw_matches':[{'path':str(raw)}]}]})
        self.assertEqual(result['counts']['invalid_slice_groups'],0)
        self.assertEqual(result['counts']['annotated_sites'],1)
        self.assertEqual(result['counts']['slice_code_covered_sites'],0)
        self.assertEqual(result['counts']['covered_sites'],0)

    def test_unsupported_graph_anchor_uses_ast_kind_and_remains_strictly_bound(self):
        source='pragma solidity 0.4.26; contract C {function f(uint n) public {while(block.timestamp>n){n--;}}}'
        aligned=align_candidates(compiled(source,[report(source,'r',category='SWC-116',quote='block.timestamp')]))
        group=next(g for g in aligned['semantic_alignment']['groups'] if g['record_ids']==['r'])
        seed=group['anchor_nodes'][0]
        self.assertEqual(seed['basis'],'compiler_ast_location')
        self.assertEqual(seed['kind'],'MemberAccess')
        self.assertEqual(seed['semantic_role'],'environment')
        self.assertNotIn(seed['id'],aligned['semantic_alignment']['graphs'][seed['file']]['nodes'])
        validator=EvidenceSliceValidator(aligned['files'])
        self.assertTrue(validator.validate(group['evidence_slice'],[seed])['valid'])
        self.assertEqual(group['evidence_slice']['guard_closure']['status'],'partial')
        self.assertTrue(any(s['quote']=='block.timestamp' for s in group['evidence_slice']['segments']))
        for change in ({'kind':'environment'},{'function_ast_id':-123},{'start':0,'end':len(source)}):
            with self.subTest(change=change):
                forged=dict(seed,**change)
                sliced=extract_evidence_slice(aligned['files'],aligned['semantic_alignment']['graphs'],[forged])
                verdict=validator.validate(sliced,[forged])
                self.assertFalse(verdict['valid'])
                self.assertIn('seed_not_bound_to_trusted_ast',verdict['issues'])
