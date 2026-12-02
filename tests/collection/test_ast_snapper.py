from unittest import TestCase

from contract_evidence.collection.ast_snapper import snap_proposals
from tests.support.solidity_review import compile_review_context


class AstSnapperTest(TestCase):
    def setUp(self):
        self.index,self.ctx=compile_review_context("""contract Ledger {
  uint private total;
  bool private active;
  modifier open() {
    require(active);
    _;
  }
  function credit(uint n) external open {
    record(n);
  }
  function record(uint n) private {
    total += n;
  }
  function separate() external {
    total = 0;
  }
}""")
        self.f={'example.sol':dict(index=self.index,source=self.index['source'],snapshot_id=self.ctx['snapshot_id'])}

    def line(self, s):
        return next(i for i,line in enumerate(self.index['source'].split('\n'),1) if s in line)

    def run_snap(self, line, fn='credit', linked=(), snapshot=None):
        return snap_proposals(self.f,dict(snapshot_id=snapshot or self.ctx['snapshot_id'],
            compilation_id=self.ctx['compilation_id'],source='source_first_14b',
            proposals=[dict(family='access_control',function=fn,primary_line=line,
                            linked_lines=list(linked),reason='Review the persistent write and its guard.')]))

    def test_signature_reaches_only_its_resolved_helper_and_modifier(self):
        line=self.line('function credit')
        rows,fail=self.run_snap(line,linked=[self.line('require(active)'),self.line('total = 0')])
        self.assertFalse(fail)
        s=rows[0]
        self.assertEqual(s['line'],self.line('total +='))
        self.assertEqual(s['snap_level'],2)
        self.assertIn(line,{l['line'] for l in s['related_evidence']})
        self.assertIn(self.line('require(active)'),{l['line'] for l in s['related_evidence']})
        self.assertNotIn(self.line('total = 0'),{l['line'] for l in s['related_evidence']})

    def test_exact_match_uses_same_scope_and_rejects_wrong_snapshot(self):
        good,fail=self.run_snap(self.line('total +='))
        self.assertEqual(good[0]['snap_level'],1)
        self.assertFalse(fail)
        for line,fn,snapshot in [(self.line('total = 0'),'credit',None),(999,'credit',None),
                                 (self.line('total +='),'credit','wrong'),
                                 (self.line('total +='),'Another.credit',None)]:
            good,fail=self.run_snap(line,fn,snapshot=snapshot)
            self.assertFalse(good)
            self.assertEqual(fail[0]['status'],'snap_failed')

    def test_signature_abstains_from_multiple_branch_effects(self):
        idx,ctx=compile_review_context("""contract C {
 uint x;
 function alter(bool b) external {
  if (b) { x=1; }
  else { x=2; }
 }
}""")
        self.index,self.ctx=idx,ctx
        self.f={'example.sol':dict(index=idx,source=idx['source'],snapshot_id=ctx['snapshot_id'])}
        sites,failed=self.run_snap(self.line('function alter'),'alter')
        self.assertFalse(sites)
        self.assertEqual(failed[0]['status'],'snap_failed')

    def test_supplied_index_cannot_forge_secondary_location_fields(self):
        from contract_evidence.collection.universal_op_index import build_universal_op_index
        ops=build_universal_op_index(self.index,self.ctx,'example.sol')
        ops[0]=dict(ops[0],line=999,end_line=999)
        with self.assertRaisesRegex(ValueError,'does not match compiler source'):
            snap_proposals(self.f,dict(snapshot_id=self.ctx['snapshot_id'],compilation_id=self.ctx['compilation_id'],
                source='source_first_14b',proposals=[]),operations={'example.sol':ops})

    def test_manual_receipt_rejects_empty_reason_and_redundant_families(self):
        line=self.line('total +=')
        item=dict(family='access_control',function='credit',primary_line=line,
                  linked_lines=[],reason='Review state update authorization.')
        rows,rejected=snap_proposals(self.f,dict(snapshot_id=self.ctx['snapshot_id'],
            compilation_id=self.ctx['compilation_id'],source='source_first_14b',
            proposals=[dict(item,reason='  '),item,item]))
        self.assertEqual(len(rows),1)
        self.assertEqual([p['reason'] for p in rejected],['invalid_proposal','invalid_proposal'])

    def test_invalid_link_does_not_discard_valid_primary(self):
        good,bad=self.run_snap(self.line('total +='),linked=[self.line('total +='),999])
        self.assertFalse(bad)
        self.assertEqual(good[0]['line'],self.line('total +='))
        self.assertTrue(all(p['line']!=999 for p in good[0]['related_evidence']))
