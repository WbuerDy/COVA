import unittest

from contract_evidence.collection.review_evidence import source_snap_slots
from contract_evidence.collection.operation_ranking import top_operations


class SourceSnapSlotsTest(unittest.TestCase):
    def point(self, i, category='access_control'):
        return dict(ast_id=i, file='Code.sol', snapshot_id='S', compilation_id='C', start=i, end=i+1,
                    line=i, lines=[i], quote='x', function_ast_id=1, concrete=True, category=category,
                    related_evidence=[])

    def test_one_per_source_in_slot_order_and_deduplicated(self):
        p=self.point
        rows=source_snap_slots([p(5),p(2)],[p(2),p(8)],[p(2),p(9)],[p(2)])
        self.assertEqual([(x['ast_id'],x['stage_source'],x['slot']) for x in rows],
            [(2,'native_tool_coordinate',1),(8,'structure',2),(9,'source_first_14b',3)])
        self.assertEqual(top_operations({'source_snap_operations':rows}),rows)

    def test_same_coordinate_merges_provenance_without_more_slots(self):
        p=self.point
        model=dict(p(2),signal_id='receipt',requested_global_line=2,snap_level=1,proposal_rank=1)
        rows=source_snap_slots([p(2)],[p(2)],[model],[p(4)])
        self.assertEqual([x['ast_id'] for x in rows],[2,4])
        self.assertEqual(rows[0]['source_first_receipts'][0]['signal_id'],'receipt')
        self.assertEqual(rows[1]['slot'],2)

    def test_three_slots_keep_original_distinct_coordinates_when_full(self):
        p=self.point
        old=[p(2),p(4),p(6)]
        rows=source_snap_slots([p(2)],[p(8)],[p(9)],old)
        self.assertEqual([r['ast_id'] for r in rows],[2,4,6])

    def test_normal_inspect_exports_native_ledger_and_judgment_shapes(self):
        from hashlib import sha256
        import json
        from pathlib import Path
        import subprocess
        import sys
        from tempfile import TemporaryDirectory

        from tests.evidence.model.test_evidence_packet import record
        from tests.support.solidity_review import compile_review_context

        idx,ctx=compile_review_context("""contract C {
 uint private n;
 function update(uint v) external {
  n=v;
 }
}""")
        source=idx['source']
        data=dict(record(source,[],compiler_ast=idx['compiler_ast']),id='v5-smoke')
        line=next(i for i,s in enumerate(source.split('\n'),1) if 'n=v' in s)
        evidence=dict(id=data['id'],snapshot_id=sha256(source.encode()).hexdigest(),
                      compilation_id=ctx['compilation_id'],source='source_first_14b',proposals=[
                      dict(family='access_control',function='update',primary_line=line,linked_lines=[],
                           reason='Review authorization for this persistent update.')])
        with TemporaryDirectory() as tmp:
            tmp=Path(tmp)
            raw=tmp/'in.json';receipts=tmp/'receipts.jsonl';out=tmp/'out.json'
            raw.write_text(json.dumps([data]))
            receipts.write_text(json.dumps(evidence)+'\n')
            result=subprocess.run([sys.executable,'-B','-m','contract_evidence','inspect','--records',str(raw),
                '--output',str(out),'--candidate-mode','source-snap-v5','--source-first-receipts',str(receipts),
                '--judgment-cards','--cluster-ledger'],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            row=json.loads(out.read_text())[0]
        self.assertEqual(row['candidate_mode'],'source-snap-v5')
        self.assertFalse(row['snap_rejections'])
        observation=row['judgment_material']['cards']['access_control']['observations'][0]
        self.assertEqual(observation['source'],'source_first_14b')
        cluster=row['cluster_ledger']['families']['access_control']
        self.assertEqual(cluster['groups'],[])
        self.assertEqual(cluster['unbound'][0]['origin'],'model_proposal')
