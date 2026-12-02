"""Whole-candidate grouping, lossless shared indexes, and global accounting."""
import copy
import importlib
import json
import unittest

from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.common.schema import source_digest, dumps

LABELS = {'SWC-104': 'Unchecked call', 'SWC-107': 'Reentrancy', 'no_target': 'None'}


def record(count=6):
    source = '''contract PRIVATE_SOURCE_CANARY {bool locked;uint amount;
modifier lock(){require(!locked);locked=true;_;locked=false;}
function f(address a) public lock {bool ok=a.call("");require(ok);amount=1;}}'''
    return dict(id='fixture', source=source, filename='PRIVATE_FILE_CANARY.sol', truth='TRUTH_CANARY',
                evidence=[dict(id='r'+str(i), source='fixture', category='SWC-104',
                               snapshot_id=source_digest(source), quotes=['a.call("")']) for i in range(count)])


class Tokenizer:
    fingerprint = 'group-unit-tokenizer'
    def count(self, messages):
        return len(dumps(messages)) // 4 + 1


class EvidenceGroupTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module('contract_evidence.evidence.model.evidence_groups')
        self.packet = prepare_evidence(record(), LABELS)['packet']

    def test_shared_reference_sets_expand_without_fact_or_permission_loss(self):
        before = copy.deepcopy(self.packet)
        wire = self.mod.compact_packet(self.packet)
        self.assertTrue(wire.get('evidence_sets'))
        self.assertLess(len(dumps(wire)), len(dumps(self.packet)))
        self.assertEqual(self.mod.expand_packet(wire), self.packet)
        self.assertEqual(self.packet, before)
        validate_packet(wire)

    def test_dangling_or_duplicate_reference_sets_are_rejected(self):
        wire = self.mod.compact_packet(self.packet)
        broken = copy.deepcopy(wire);broken['candidates'][0]['evidence_set_ids']=['E9999']
        with self.assertRaises(ValueError):self.mod.expand_packet(broken)
        broken = copy.deepcopy(wire);broken['evidence_sets'].append(broken['evidence_sets'][0])
        with self.assertRaises(ValueError):self.mod.expand_packet(broken)

    def test_unused_reference_sets_cannot_hide_source_or_missing_facts(self):
        wire=self.mod.compact_packet(self.packet)
        for bad in ('contract PRIVATE_SOURCE_CANARY {}','O999999'):
            broken=copy.deepcopy(wire)
            broken['evidence_sets'].append(dict(id='E999',evidence_ids=[bad]))
            with self.assertRaises(ValueError):validate_packet(broken)

    def test_context_splitting_and_indivisible_failure_keep_complete_candidates(self):
        from contract_evidence.evidence.runtime.evidence_inference import INSTRUCTION
        class SizeTokenizer(Tokenizer):
            def count(self,messages):
                return 100+1000*len(json.loads(messages[1]['content'])['evidence']['candidates'])
        plan=self.mod.plan_requests(self.packet,SizeTokenizer(),LABELS,INSTRUCTION,
            context_window=6500,total_budget=100000,max_output_tokens=4096)
        self.assertEqual([len(g['candidate_ids']) for g in plan['groups']],[2,2,2])
        plan=self.mod.plan_requests(self.packet,SizeTokenizer(),LABELS,INSTRUCTION,
            context_window=5000,total_budget=100000,max_output_tokens=4096)
        self.assertEqual(plan['blocked_reason'],'evidence_request_exceeds_context')
        self.assertEqual(len(plan['candidate_ids']),6)

    def test_closed_group_keeps_referenced_fact_but_does_not_expand_citation_permission(self):
        p = copy.deepcopy(self.packet)
        c = p['candidates'][0]
        p['evidence'].append(dict(id='G999',kind='guard',guard_kind='if',function_id='F1',condition=dict(kind='literal',literal_kind='boolean',value=True)))
        operation=next(f for f in p['evidence'] if f['kind']=='operation')
        operation['control_path']=[dict(guard_id='G999',branch='true_branch')]
        selected=self.mod.select_packet(p,[c['id']])
        self.assertIn('G999',{f['id'] for f in selected['evidence']})
        self.assertEqual(selected['candidates'][0]['evidence_ids'],c['evidence_ids'])
        self.assertEqual(len(selected['evidence']),len({f['id'] for f in selected['evidence']}))
        validate_packet(selected)

    def test_large_candidate_set_is_partitioned_with_all_evidence_and_stable_ids(self):
        from contract_evidence.evidence.runtime.evidence_inference import INSTRUCTION
        p=prepare_evidence(record(42),LABELS)['packet'];tok=Tokenizer()
        plan=self.mod.plan_requests(p,tok,LABELS,INSTRUCTION,context_window=98304,total_budget=1000000,max_output_tokens=1024)
        self.assertIsNone(plan['blocked_reason'])
        self.assertGreater(len(plan['groups']),1)
        ids=[c for g in plan['groups'] for c in g['candidate_ids']]
        self.assertEqual(sorted(ids),sorted(c['id'] for c in p['candidates']))
        self.assertEqual(len(ids),len(set(ids)))
        for g in plan['groups']:
            subset=self.mod.select_packet(p,g['candidate_ids'])
            self.assertLessEqual(len(subset['candidates'])*112+256,1024)
            self.assertEqual({f['id'] for f in subset['evidence']},set().union(*(set(c['evidence_ids']) for c in subset['candidates'])))
            self.assertLessEqual(g['input_tokens']+1024,98304)
        shuffled=copy.deepcopy(p);shuffled['candidates'].reverse();shuffled['evidence'].reverse()
        self.assertEqual(plan,self.mod.plan_requests(shuffled,tok,LABELS,INSTRUCTION,context_window=98304,total_budget=1000000,max_output_tokens=1024))

    def test_too_small_total_budget_preserves_full_unfinished_candidate_set(self):
        from contract_evidence.evidence.runtime.evidence_inference import INSTRUCTION
        plan=self.mod.plan_requests(self.packet,Tokenizer(),LABELS,INSTRUCTION,context_window=98304,total_budget=1,max_output_tokens=1024)
        self.assertEqual(plan['blocked_reason'],'evidence_request_exceeds_budget')
        self.assertEqual(set(plan['candidate_ids']),{c['id'] for c in self.packet['candidates']})

    def test_cost_breakdown_adds_to_full_chat_count(self):
        from contract_evidence.evidence.runtime.evidence_inference import INSTRUCTION
        costs=self.mod.message_costs(self.packet,Tokenizer(),LABELS,INSTRUCTION)
        self.assertEqual(costs['total'],costs['instructions_and_envelope']+costs['facts_and_types']+costs['candidate_indexes'])
        self.assertEqual(costs['total'],Tokenizer().count(self.mod.render(self.packet,LABELS,INSTRUCTION)))


class SelectionCompletenessTests(unittest.TestCase):
    def test_unrelated_function_does_not_expand_selected_evidence(self):
        original=record(1)
        changed=copy.deepcopy(original)
        changed['source']=original['source'][:-1]+'function unrelated(uint x) public returns(uint){return x*9;}}'
        for report in changed['evidence']:report['snapshot_id']=source_digest(changed['source'])
        before=prepare_evidence(original,LABELS)['packet'];after=prepare_evidence(changed,LABELS)['packet']
        for key in ('evidence','candidates','symbol_types'):
            self.assertEqual(before[key],after[key])
        self.assertEqual(before['coverage']['selected_function_count'],after['coverage']['selected_function_count'])

    def test_pruned_neighbor_call_does_not_leave_dangling_gap_reference(self):
        from contract_evidence.evidence.model.evidence_groups import select_packet
        source='contract C {uint funds;function f(address a) public {require(funds>0);a.call("");}function change() public {funds=5;unknownEvent();}}'
        r=dict(source=source,evidence=[dict(id='r',source='fixture',category='SWC-104',
            snapshot_id=source_digest(source),quotes=['a.call("")'])])
        packet=prepare_evidence(r,LABELS)['packet']
        selected=select_packet(packet,[c['id'] for c in packet['candidates']])
        self.assertTrue(any(f['kind']=='state_relation' and f['writers'] for f in selected['evidence']))

    def test_grounded_pointer_without_matching_risk_anchor_retains_available_context(self):
        source='contract C {function f(address a) public {require(a!=address(0));uint x=1;}}'
        value=dict(source=source,evidence=[dict(id='r',source='fixture',category='SWC-104',
                    snapshot_id=source_digest(source),quotes=['require(a!=address(0))'])])
        result=prepare_evidence(value,LABELS)
        self.assertEqual(result['packet']['candidates'][0]['alignment'],'unlocated')
        self.assertTrue(any(f['kind']=='guard' for f in result['packet']['evidence']))
        self.assertTrue(any(f['kind']=='operation' for f in result['packet']['evidence']))

    def test_caller_modifier_protection_is_not_dropped_for_internal_risk(self):
        source='''contract C {bool locked;modifier lock(){require(!locked);locked=true;_;locked=false;}
function run(address a) public lock {pay(a);}function pay(address a) internal {a.call("");}}'''
        value=dict(source=source,evidence=[dict(id='r',source='fixture',category='SWC-104',
                    snapshot_id=source_digest(source),quotes=['a.call("")'])])
        p=prepare_evidence(value,LABELS)['packet']
        self.assertTrue(any(f.get('guard_kind')=='modifier_application' for f in p['evidence']))


class GroupExecutionTests(unittest.TestCase):
    def execute(self, verdict='supported', fail_at=None, unknown_at=None, invalid_at=None,
                boundary=False, tokenizer=None, **kwargs):
        from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
        from contract_evidence.evidence.model.evidence_groups import expand_packet
        calls=[];tok=tokenizer or Tokenizer();snapshots=[]
        def remote(url,payload,timeout):
            number=len(calls);calls.append(copy.deepcopy(payload))
            self.assertEqual(snapshots[-1]['ledger'][-1]['status'],'pending')
            if number==fail_at:raise OSError('simulated transport failure')
            data=json.loads(payload['messages'][1]['content'])
            if 'group_checks' in data:
                checks=data['group_checks'];cid=next(c for c in checks if checks[c]['verdict']=='supported')
                category=next(c['category'] for c in data['candidates'] if c['id']==cid)
                value=dict(prediction=dict(label=category,evidence=checks[cid]['evidence'],location=[cid]))
            else:
                p=expand_packet(data['evidence']);semantic={f['id'] for f in p['evidence'] if f['kind']=='operation'}
                checks={c['id']:dict(verdict=verdict,reason='Fixture check',evidence=[next(e for e in c['evidence_ids'] if e in semantic)],
                    missing=[dict(kind='control_flow',evidence_id=next(e for e in c['evidence_ids'] if e in semantic))] if verdict=='insufficient' else []) for c in p['candidates']}
                first=p['candidates'][0]
                prediction=(None if verdict=='insufficient' else dict(label='no_target' if verdict=='refuted' else first['category'],
                    evidence=checks[first['id']]['evidence'],location=[] if verdict=='refuted' else [first['id']]))
                value=dict(checks=checks,prediction=prediction)
            if number==invalid_at:value={'INJECTED_SOURCE_CANARY':'contract secret {}'}
            usage=dict(prompt_tokens=tok.count(payload['messages']),completion_tokens=100)
            return dict(model='fixed14B',usage=None if number==unknown_at else usage,
                        choices=[dict(finish_reason='stop',message=dict(content=json.dumps(value)))])
        def publish(row):
            snapshots.append(row)
            if boundary:
                from tests.experiments.test_smartbugs_evidence_runner import runner
                runner.validate_model_boundary(row,LABELS)
        row=analyze_evidence(record(12),tok,'fixed14B','http://unused/v1',labels=LABELS,
            max_output_tokens=1216,transport=remote,on_progress=publish,**kwargs)
        return row,calls

    def test_grouped_results_enter_one_global_registry_and_selection(self):
        row,calls=self.execute()
        self.assertEqual(row['status'],'ok')
        self.assertEqual(len(row['checks']),12)
        self.assertEqual(len({c['candidate_id'] for c in row['checks']}),12)
        self.assertEqual(len(calls),3)
        self.assertEqual(row['calls'],3)
        self.assertEqual(row['usage']['output_tokens'],300)
        self.assertEqual(row['unfinished_candidate_ids'],[])
        for sentinel in ('PRIVATE_SOURCE_CANARY','PRIVATE_FILE_CANARY','TRUTH_CANARY'):
            self.assertNotIn(sentinel,json.dumps(calls))
        self.assertNotIn('Fixture check',calls[-1]['messages'][1]['content'])

    def test_later_failure_preserves_completed_checks_and_unfinished_ids(self):
        row,calls=self.execute(fail_at=1)
        self.assertEqual(row['status'],'failed')
        self.assertEqual(len(calls),2)
        self.assertEqual(len(row['checks']),6)
        self.assertEqual(len(row['unfinished_candidate_ids']),6)
        self.assertIsNone(row['prediction'])
        self.assertIsNone(row['usage'])

    def test_unknown_usage_stops_later_groups(self):
        row,calls=self.execute(unknown_at=0)
        self.assertEqual(row['status'],'failed')
        self.assertEqual(len(calls),1)
        self.assertEqual(len(row['unfinished_candidate_ids']),12)

    def test_group_correction_does_not_repeat_finished_groups_or_raw_model_text(self):
        row,calls=self.execute(invalid_at=1)
        self.assertEqual(row['status'],'ok')
        self.assertEqual(len(calls),4)
        self.assertNotIn('INJECTED_SOURCE_CANARY',json.dumps(calls))
        self.assertNotIn('contract secret',json.dumps(calls))

    def test_all_refuted_is_global_only_after_all_groups_finish(self):
        row,calls=self.execute(verdict='refuted')
        self.assertEqual(row['prediction']['label'],'no_target')
        self.assertEqual(len(row['checks']),12)
        self.assertEqual(len(calls),2)

    def test_all_insufficient_remains_incomplete_with_every_check_retained(self):
        row,calls=self.execute(verdict='insufficient')
        self.assertEqual(row['status'],'incomplete')
        self.assertIsNone(row['prediction'])
        self.assertEqual(len(row['checks']),12)
        self.assertEqual(len(calls),2)

    def test_runner_boundary_accepts_all_group_and_selection_envelopes(self):
        from tests.experiments.test_smartbugs_evidence_runner import runner
        row,_=self.execute(boundary=True,invalid_at=1)
        runner.validate_model_boundary(row,LABELS)
        bad=copy.deepcopy(row)
        data=json.loads(bad['ledger'][1]['messages'][1]['content']);data['source']='SOURCE_LEAK'
        bad['ledger'][1]['messages'][1]['content']=json.dumps(data)
        with self.assertRaises(ValueError):runner.validate_model_boundary(bad,LABELS)

    def test_failed_selection_retains_all_checks_without_partial_prediction(self):
        row,calls=self.execute(fail_at=2,boundary=True)
        self.assertEqual(row['status'],'failed')
        self.assertEqual(len(row['checks']),12)
        self.assertEqual(row['unfinished_candidate_ids'],[])
        self.assertIsNone(row['prediction'])

    def test_selection_context_exhaustion_retains_completed_registry(self):
        class SelectionTooLarge(Tokenizer):
            def count(self,messages):
                return 5000 if 'group_checks' in json.loads(messages[1]['content']) else 1500
        row,calls=self.execute(tokenizer=SelectionTooLarge(),context_window=4096,boundary=True)
        self.assertEqual(row['status'],'incomplete')
        self.assertEqual(row['reason'],'group_budget_or_context_exhausted')
        self.assertEqual(len(row['checks']),12)
        self.assertEqual(row['unfinished_candidate_ids'],[])
        self.assertEqual(len(calls),2)
        self.assertIsNone(row['prediction'])

    def test_selection_correction_reuses_fixed_checks_without_model_text(self):
        row,calls=self.execute(invalid_at=2,boundary=True)
        self.assertEqual(row['status'],'ok')
        self.assertEqual(len(calls),4)
        self.assertNotIn('INJECTED_SOURCE_CANARY',json.dumps(calls))
        self.assertNotIn('Fixture check',calls[-1]['messages'][1]['content'])

    def test_selection_rejects_untyped_or_duplicate_fixed_checks(self):
        from contract_evidence.evidence.runtime.evidence_inference import selection_data
        row,_=self.execute()
        checks=copy.deepcopy(row['checks']);checks[0]['verdict']='contract SOURCE_LEAK {}'
        with self.assertRaises(ValueError):selection_data(row['evidence_packet'],checks,LABELS)
        checks=copy.deepcopy(row['checks']);checks.append(checks[0])
        with self.assertRaises(ValueError):selection_data(row['evidence_packet'],checks,LABELS)

    def test_runner_preflight_uses_group_plan_instead_of_total_candidate_cap(self):
        from tests.experiments.test_smartbugs_evidence_runner import runner
        from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
        row=analyze_evidence(record(42),Tokenizer(),'fixed14B','http://unused/v1',labels=LABELS,
                             max_output_tokens=1024,dry_run=True)
        row['candidate_count']=42
        config=dict(max_output_tokens=1024,context_window=98304,total_budget=1048576)
        runner.validate_preflight_row(row,config)
        bad=copy.deepcopy(row);bad['request_plan']['groups'][0]['input_tokens']+=1
        with self.assertRaises(ValueError):runner.validate_preflight_row(bad,config)


if __name__=='__main__':unittest.main()
