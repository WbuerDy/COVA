import copy
import json
import unittest
from contract_evidence.collection.candidates import align_candidates
from contract_evidence.collection import neural_candidates as neural
from tests.collection.test_semantic_alignment import compiled, report, CALL_SOURCE, CHAIN_SOURCE


def wire(query, node, swc='SWC-107', run='run1'):
    return dict(query_id=query['id'],query_sha256=query['query_sha256'],
                model_identity=dict(base_revision='488639f1ff808d1d3d0ba301aef8c11461451ec5',adapter_sha256=None,run_id=run),
                raw_response=json.dumps(dict(swc_id=swc,ast_node_id=node)))


class NeuralPoolTests(unittest.TestCase):
    def test_pool_independently_rejects_unbound_model_identities(self):
        record, aligned = self.setup_record()
        q = neural.build_neural_queries(record, aligned)['queries'][0]
        valid = wire(q, q['allowed_nodes'][0]['ast_node_id'])
        for changes in [dict(base_revision='base'), dict(adapter_sha256='old'), dict(run_id=' '), dict(extra=True)]:
            malformed = copy.deepcopy(valid)
            malformed['model_identity'].update(changes)
            pool = neural.augment_candidate_pool(record, aligned, [malformed])
            self.assertEqual(pool['signals'], [])
            self.assertEqual(pool['rejected'][0]['reason'], 'invalid_model_identity')

    def setup_record(self, reports=None, source=CALL_SOURCE, **extra):
        record=compiled(source,reports if reports is not None else [report(source,'unknown',category='unknown',lines=[4])],**extra)
        return record,align_candidates(record)
    def test_actual_source_whitelist_all_swc_and_private_hash(self):
        record,aligned=self.setup_record(); snapshot=copy.deepcopy(aligned)
        built=neural.build_neural_queries(record,aligned)
        q=built['queries'][0]
        self.assertEqual(len(q['allowed_swc_ids']),37)
        actual={n['id'] for f in aligned['files'].values() for n in f['index']['ast_nodes']}
        self.assertTrue({n['ast_node_id'] for n in q['allowed_nodes']} <= actual)
        self.assertLessEqual(len(q['allowed_nodes']),24);self.assertLessEqual(len(q['code']),6500)
        self.assertEqual(aligned,snapshot)
    def test_coarse_valid_source_is_queried_but_conflicting_source_rejected(self):
        reports=[report(CALL_SOURCE,'coarse',category='unknown'),report(CALL_SOURCE,'bad',category='unknown',snapshot_id='bad')]
        record,aligned=self.setup_record(reports)
        built=neural.build_neural_queries(record,aligned)
        self.assertEqual(built['audit']['considered_report_ids'],['bad','coarse'])
        self.assertEqual([q['parent_report_ids'] for q in built['queries']],[['coarse']])
        self.assertIn('bad',{r['report_id'] for r in built['audit']['rejected']})
    def test_unknown_never_becomes_static_vote_and_archives_retained(self):
        reports=[report(CALL_SOURCE,'unknown',category='unknown',lines=[4]),report(CALL_SOURCE,'known',tool='mythril',category='SWC-107',lines=[4]),report(CALL_SOURCE,'style',category='unknown',detector='naming-convention')]
        record,aligned=self.setup_record(reports); before=copy.deepcopy(aligned)
        q=neural.build_neural_queries(record,aligned)['queries'][0]
        sink=next(n['ast_node_id'] for n in q['allowed_nodes'] if n['sink_kind'])
        native=neural.augment_candidate_pool(record,aligned,[])
        pool=neural.augment_candidate_pool(record,aligned,[wire(q,sink),wire(q,sink,run='run2')])
        self.assertEqual(aligned,before)
        self.assertEqual({g['id'] for g in aligned['semantic_alignment']['groups']},{e['id'] for e in pool['entries'] if e['native_group_id']})
        self.assertEqual({e['id']:e['static_swc_votes'] for e in native['entries']},{e['id']:e['static_swc_votes'] for e in pool['entries'] if e['native_group_id']})
        self.assertEqual(len(pool['signals']),1)
        self.assertTrue(all('slither' not in voters for e in pool['entries'] for voters in e['static_swc_votes'].values()))
        self.assertTrue(any(e['witnessed_links'] for e in pool['entries']))
    def test_stale_binding_forged_wire_and_wrong_source_rejected(self):
        record,aligned=self.setup_record(); q=neural.build_neural_queries(record,aligned)['queries'][0]
        node=q['allowed_nodes'][0]['ast_node_id']; good=wire(q,node)
        bad=dict(good,query_sha256='wrong'); forged=dict(good,valid=True)
        pool=neural.augment_candidate_pool(record,aligned,[bad,forged])
        self.assertEqual(len(pool['rejected']),2); self.assertFalse(pool['signals'])
        changed=copy.deepcopy(record); changed['source']+='\n'
        with self.assertRaises(ValueError):neural.augment_candidate_pool(changed,aligned,[good])
    def test_strict_blind_requires_three_healthy_scoped_tools_and_no_unknown_alert(self):
        runs=[dict(id=t,tool=t,status='ok',scope={'files':['contract.sol']}) for t in ['slither','mythril','smartcheck']]
        record,aligned=self.setup_record([],tool_runs=runs)
        built=neural.build_neural_queries(record,aligned)
        self.assertTrue(built['queries']); self.assertTrue(all(q['task']=='propose_blind_spot' for q in built['queries']))
        self.assertTrue(all(n['sink_kind'] and not n['context_only'] for q in built['queries'] for n in q['allowed_nodes']))
        for change in ['timeout','scope','unknown_alert']:
            value=copy.deepcopy(record)
            if change=='timeout':value['tool_runs'][0]['status']='timeout'
            elif change=='scope':value['tool_runs'][0]['scope']=None
            else:value['evidence']=[report(CALL_SOURCE,'u',category='unknown')]
            built=neural.build_neural_queries(value,align_candidates(value))
            self.assertFalse([q for q in built['queries'] if q['task']=='propose_blind_spot'])

    def test_neural_or_other_analyzer_cannot_replace_one_of_three_native_tools(self):
        for third in ['qwen', 'llm-proposer', 'another-analyzer']:
            runs = [dict(id=t, tool=t, status='ok', scope={'files': ['contract.sol']})
                    for t in ['slither', 'mythril', third]]
            record, aligned = self.setup_record([], tool_runs=runs)
            built = neural.build_neural_queries(record, aligned)
            self.assertFalse([q for q in built['queries'] if q['task'] == 'propose_blind_spot'])
    def test_optional_hook_preserves_native_result(self):
        record,aligned=self.setup_record()
        augmented=align_candidates(record,neural_signals=[])
        pool=augmented.pop('candidate_pool'); self.assertTrue(pool['entries']); self.assertEqual(augmented,aligned)

    def test_reviewed_native_category_recovery_keeps_votes_and_skips_remap(self):
        native=report(CALL_SOURCE,'native',category='unknown',native_category='SWC-107',tool_run_id='slither',lines=[4])
        record,aligned=self.setup_record([native],tool_runs=[dict(id='slither',tool='slither',status='ok')])
        self.assertEqual(aligned['normalized_evidence'][0]['category'],'SWC-107')
        built=neural.build_neural_queries(record,aligned)
        self.assertNotIn('native',built['audit']['considered_report_ids'])
        pool=neural.augment_candidate_pool(record,aligned,[])
        self.assertTrue(any(e['static_swc_votes'].get('SWC-107')==['slither'] for e in pool['entries']))

    def test_state_write_is_actual_blind_sink(self):
        source='contract C { uint state; function f(uint x) public { state = x; } }'
        runs=[dict(id=t,tool=t,status='ok',scope={'files':['contract.sol']}) for t in ['slither','mythril','smartcheck']]
        record,aligned=self.setup_record([],source,tool_runs=runs)
        queries=neural.build_neural_queries(record,aligned)['queries']
        self.assertTrue(queries)
        self.assertTrue(any(n['sink_kind']=='storage_write' for q in queries for n in q['allowed_nodes']))

    def test_same_non_sink_never_uses_legacy_convergence(self):
        reports=[report(CHAIN_SOURCE,'native',category='SWC-107',quote='uint x = n'),report(CHAIN_SOURCE,'u',category='unknown')]
        record,aligned=self.setup_record(reports,CHAIN_SOURCE)
        q=neural.build_neural_queries(record,aligned)['queries'][0]
        group=next(g for g in aligned['semantic_alignment']['groups'] if 'native' in g['record_ids'])
        ident=group['anchor_nodes'][0]['ast_id']
        pool=neural.augment_candidate_pool(record,aligned,[wire(q,ident)])
        entry=next(e for e in pool['entries'] if e['id']==group['id'])
        self.assertFalse(entry['witnessed_links'])

    def test_neural_bridge_keeps_distinct_native_partitions(self):
        reports=[report(CHAIN_SOURCE,'left',category='SWC-107',quote='uint x = n'),report(CHAIN_SOURCE,'right',tool='mythril',category='SWC-107',quote='uint y = x'),report(CHAIN_SOURCE,'u',category='unknown')]
        record=compiled(CHAIN_SOURCE,reports); aligned=align_candidates(record,alignment_k_hop=0)
        q=neural.build_neural_queries(record,aligned)['queries'][0]
        sink=next(n['ast_node_id'] for n in q['allowed_nodes'] if n['sink_kind'])
        pool=neural.augment_candidate_pool(record,aligned,[wire(q,sink)])
        self.assertEqual([g['id'] for g in aligned['semantic_alignment']['groups']],[e['native_group_id'] for e in pool['entries'] if e['native_group_id']])
        native=[e for e in pool['entries'] if set(e['record_ids']) & {'left','right'}]
        self.assertEqual(len(native),2)
        self.assertTrue(all(e['witnessed_links'] for e in native))
        self.assertTrue(all(0<link['hops']<=3 for e in native for link in e['witnessed_links']))

    def test_neural_origins_and_runs_are_not_native_evidence(self):
        from contract_evidence.collection.semantic_alignment import _origin_tools, _provenance
        reports=[dict(id='n',source='neural_model:Qwen',tool_run_id='n'),dict(id='flag',source='other',neural_signal=True)]
        runs=[dict(id='n',tool='neural_model:Qwen',status='ok',supports=['SWC-107'],scope={'files':['contract.sol']})]
        origin=_origin_tools(reports,runs)
        self.assertFalse(origin['n']);self.assertFalse(origin['flag'])
        self.assertEqual(_provenance(runs,reports,['SWC-107'],{'contract.sol'},origin),[])

    def test_compiler_or_native_record_change_cannot_reuse_aligned_binding(self):
        record,aligned=self.setup_record()
        for field in ['compiler_ast','evidence']:
            changed=copy.deepcopy(record)
            if field=='compiler_ast':changed.pop('compiler_ast')
            else:changed['evidence'][0]['description']='changed report'
            with self.assertRaises(ValueError):neural.build_neural_queries(changed,aligned)

    def test_malformed_signal_identifier_is_rejected_without_crashing(self):
        record,aligned=self.setup_record();q=neural.build_neural_queries(record,aligned)['queries'][0]
        signal=wire(q,q['allowed_nodes'][0]['ast_node_id']);signal['query_id']=[]
        pool=neural.augment_candidate_pool(record,aligned,[signal])
        self.assertEqual(len(pool['rejected']),1)

    def test_context_declaration_is_uncertain_without_core_or_static_credit(self):
        record,aligned=self.setup_record()
        q=neural.build_neural_queries(record,aligned)['queries'][0]
        context=next(n for n in q['allowed_nodes'] if n['context_only'])
        pool=neural.augment_candidate_pool(record,aligned,[wire(q,context['ast_node_id'])])
        signal=pool['signals'][0]
        self.assertTrue(signal['context_only']);self.assertFalse(signal['core_credit'])
        entry=next(e for e in pool['entries'] if e['id']==signal['id'])
        self.assertFalse(entry['static_swc_votes']);self.assertFalse(entry['witnessed_links'])

    def test_duplicate_queries_preserve_all_parent_reports_and_truncation_audit(self):
        reports=[report(CALL_SOURCE,str(n),category='unknown',lines=[4]) for n in range(35)]
        record,aligned=self.setup_record(reports)
        built=neural.build_neural_queries(record,aligned,max_nodes=1)
        self.assertEqual(len(built['audit']['considered_report_ids']),35)
        self.assertEqual(len(built['queries']),1)
        query=built['queries'][0]
        self.assertEqual(set(query['parent_report_ids']),{str(n) for n in range(35)})
        self.assertEqual(len(query['allowed_nodes']),1);self.assertGreater(query['excluded_node_count'],0)
        other=neural.build_neural_queries(record,aligned,max_nodes=2)['queries'][0]
        self.assertNotEqual(query['id'],other['id'])

    def test_strict_silence_ignores_only_proved_outside_style(self):
        runs=[dict(id=t,tool=t,status='ok',scope={'files':['contract.sol']}) for t in ['slither','mythril','smartcheck']]
        for lines,expected in [([1],True),([4],False),([],False)]:
            reports=[report(CALL_SOURCE,'style',category='unknown',detector='pragma',lines=lines)]
            record,aligned=self.setup_record(reports,tool_runs=runs)
            result=neural.build_neural_queries(record,aligned)
            self.assertEqual(bool(result['queries']),expected)
            self.assertTrue(result['audit']['blind_functions'][0]['no_security_alerts'])

    def test_model_dedup_preserves_distinct_native_parent_provenance(self):
        reports=[report(CALL_SOURCE,'u1',category='unknown',description='one',lines=[4]),report(CALL_SOURCE,'u2',category='unknown',description='two',lines=[4])]
        record,aligned=self.setup_record(reports)
        queries=neural.build_neural_queries(record,aligned)['queries']
        signals=[wire(q,next(n['ast_node_id'] for n in q['allowed_nodes'] if n['sink_kind'])) for q in queries]
        pool=neural.augment_candidate_pool(record,aligned,signals)
        self.assertEqual(len(pool['signals']),1)
        self.assertEqual(pool['signals'][0]['parent_report_ids'],['u1','u2'])

    def test_native_json_roundtrip_preserves_queries_and_static_votes(self):
        reports=[report(CALL_SOURCE,'u',category='unknown',lines=[4]),report(CALL_SOURCE,'k',tool='mythril',category='SWC-107',lines=[4])]
        record,aligned=self.setup_record(reports)
        persisted=json.loads(json.dumps(aligned))
        live=neural.build_neural_queries(record,aligned)
        restored=neural.build_neural_queries(record,persisted)
        self.assertEqual(live,restored)
        q=live['queries'][0];signal=wire(q,next(n['ast_node_id'] for n in q['allowed_nodes'] if n['sink_kind']))
        self.assertEqual(neural.augment_candidate_pool(record,aligned,[signal]),neural.augment_candidate_pool(record,persisted,[signal]))
