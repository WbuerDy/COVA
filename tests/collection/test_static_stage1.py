from unittest import TestCase

from contract_evidence.collection.static_stage1_candidates import allocate_static_stage1, static_stage1_rows


class StaticStageOneTest(TestCase):
    def point(self, ident, category='denial_of_service'):
        return dict(file='contract.sol',snapshot_id='snap',compilation_id='compiled',
                    ast_id=ident,category=category,line=ident,lines=[ident],start=ident,end=ident+1,
                    function_ast_id=9,quote='x',concrete=True,related_evidence=[],strength=.9)

    def test_relation_can_admit_family_with_no_model_and_locks_tool_first(self):
        f='denial_of_service'
        cases={'case':dict(core={},base={},native={f:[self.point(3)]},
                           restored={f:[self.point(1),self.point(2)]},extras={},context=[])}
        self.assertEqual(allocate_static_stage1(cases),{'case':[f]})
        card=static_stage1_rows(cases['case'],[f])[0]
        self.assertEqual(card['neural_sites'],[])
        self.assertEqual([(p['ast_id'],p['slot']) for p in card['source_snap_operations']],[(3,1),(1,2),(2,3)])

    def test_partition_limit_prefers_core_and_validated_relations(self):
        f='denial_of_service'; order='front_running'; access='access_control'
        cases={i:dict(core={access:{'report_ids':['r']}},base={},native={},
                      restored={f:[self.point(1)]},extras={order:[self.point(2,order)]},context=[])
               for i in ('a','b')}
        out=allocate_static_stage1(cases)
        self.assertEqual(out,{'a':[access,f],'b':[access,f]})

    def test_one_hop_dependency_has_a_bound_entry_and_external_effect(self):
        from tests.support.solidity_review import compile_review_context
        from contract_evidence.collection.static_availability_review import one_hop_availability_chains

        source,ctx=compile_review_context("""interface Provider { function ready() external returns (bool); }
contract Coordinator {
    Provider provider;
    uint requests;
    function collect(uint times) external {
        for (uint i=0; i<times; ++i) { readProvider(); }
    }
    function finish() external {
        require(readProvider()); requests+=1;
    }
    function readProvider() private returns (bool) { return provider.ready(); }
}""")
        sites=list(one_hop_availability_chains(source,ctx,'example.sol'))
        self.assertEqual({p['rule'] for p in sites},
            {'loop_with_resolved_helper_dependency','entry_requires_resolved_helper_result'})
        self.assertTrue(all(len(s['related'])>=2 and s['ast_id'] not in {r['ast_id'] for r in s['related']} for s in sites))

    def test_local_relation_context_needs_an_admitted_family(self):
        f='denial_of_service'
        weak=dict(self.point(8),strength=.36)
        b=dict(core={},base={},native={},restored={f:[weak]},extras={},context=[])
        self.assertEqual(allocate_static_stage1({'sample':b}),{'sample':[]})
        b['restored'][f].insert(0,self.point(7))
        card=static_stage1_rows(b,[f])[0]
        self.assertEqual([p['ast_id'] for p in card['source_snap_operations']],[7,8])

    def test_authority_location_can_only_rank_within_an_admitted_family(self):
        family = 'access_control'
        hint = dict(self.point(8, family), strength=.30, retrieval_priority=.82,
                    location_only=True, admission_eligible=False, static_vote=False)
        book = dict(core={}, base={}, native={}, restored={}, extras={}, context=[],
                    authority_locations=[hint])
        self.assertEqual(allocate_static_stage1({'sample': book}), {'sample': []})
        book['native'][family] = [self.point(3, family)]
        card = static_stage1_rows(book, [family])[0]
        points = card['source_snap_operations']
        self.assertEqual([p['ast_id'] for p in points], [3, 8])
        self.assertFalse(points[1]['static_vote'])

    def test_mixed_model_input_and_out_of_scope_native_votes_are_rejected(self):
        from contract_evidence.collection.static_stage1_candidates import static_report_boundary, validate_static_input
        with self.assertRaisesRegex(ValueError,'model-derived'):
            validate_static_input({'evidence':[{'source':'archive','model_identity':'archived-local-model'}]})
        with self.assertRaisesRegex(ValueError,'model-derived'):
            validate_static_input({'evidence':[{'stage_source':'function_slice_14b'}]})
        run=dict(id='t',tool='example',status='ok',scope={'files':['other.sol']},supports=['SWC-113'])
        alert=dict(id='a',source='example',category='SWC-113',tool_run_id='t',file='contract.sol')
        result=static_report_boundary({'tool_runs':[run],'normalized_evidence':[alert]})
        self.assertEqual(result['excluded_category_report_ids'],['a'])

    def test_unchecked_unary_read_does_not_nominate_a_storage_write(self):
        from tests.support.solidity_review import compile_review_context
        from contract_evidence.collection.static_stage1_candidates import _arithmetic_sites
        index,ctx=compile_review_context("""contract Unit {
    int private level;
    function display() external view returns (int) { unchecked { return -level; } }
}""")
        index['compiler_ast']['provenance']['compiler']={'version':'0.8.28'}
        self.assertEqual(list(_arithmetic_sites(index,ctx,'example.sol')),[])

    def test_caught_helper_dependency_does_not_nominate_availability(self):
        from tests.support.solidity_review import compile_review_context
        from contract_evidence.collection.static_availability_review import one_hop_availability_chains
        source,ctx=compile_review_context("""interface Provider { function ready() external returns (bool); }
contract Coordinator {
    Provider provider;
    function collect(uint times) external {
        for (uint i=0; i<times; ++i) { readProvider(); }
    }
    function readProvider() private { try provider.ready() {} catch {} }
}""")
        self.assertEqual(list(one_hop_availability_chains(source,ctx,'example.sol')),[])
