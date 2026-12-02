"""The whole-source candidate interface accepts no labels or operation inventories."""
import json
import unittest

from contract_evidence.common.taxonomy import SMARTBUGS_FAMILIES


SOURCE = ('// private label\ncontract Classroom {\n'
          '  string note = "hidden annotation";\n'
          '  function vulnerableFold(uint x) external pure returns (uint) {\n'
          '    return x + 1;\n  }\n}\n')


class SourceFirstProposer(unittest.TestCase):
    def test_prompt_preserves_original_line_numbers_and_masks_hints(self):
        from contract_evidence.collection.source_first_proposer import messages, masked_source
        masked, names = masked_source(SOURCE)
        _, user = messages(SOURCE)
        self.assertEqual(len(masked.split('\n')),len(SOURCE.split('\n')))
        self.assertIn('5 |     return x + 1;',user['content'])
        for hidden in ('private label','Classroom','vulnerableFold','hidden annotation'):
            self.assertNotIn(hidden,user['content'])
        self.assertIn('vulnerableFold',names.values())
        system, _ = messages(SOURCE)
        self.assertTrue(all(f in system['content'] for f in SMARTBUGS_FAMILIES))

    def test_parsing_uses_real_source_lines_and_restores_masked_function(self):
        from contract_evidence.collection.source_first_proposer import parse_proposals, masked_source
        alias=next(k for k,v in masked_source(SOURCE)[1].items() if v=='vulnerableFold')
        proposal=dict(family='arithmetic', function=alias, primary_line=5,linked_lines=[],reason='Review the integer result.')
        self.assertEqual(parse_proposals(json.dumps({'proposals':[proposal]}),SOURCE),[dict(proposal,function='vulnerableFold')])
        self.assertEqual(parse_proposals('[]',SOURCE),[])

    def test_invalid_members_fail_closed_and_valid_siblings_remain(self):
        from contract_evidence.collection.source_first_proposer import review_response
        p=dict(family='arithmetic',function='f',primary_line=5,linked_lines=[],reason='Review integer type.')
        for invalid in (dict(p,family='other'),dict(p,primary_line=True),dict(p,primary_line=100),
                        dict(p,primary_line=1),dict(p,linked_lines=[True]),dict(p,linked_lines=['2']),
                        dict(p,reason=''),dict(p,ast_id=99)):
            with self.subTest(invalid=invalid):
                v,errors=review_response(json.dumps({'proposals':[invalid,p]}),SOURCE)
                self.assertEqual(v,[p]);self.assertEqual(len(errors),1)

    def test_numeric_links_pruned_independently_and_reported_without_losing_anchor(self):
        from contract_evidence.collection.source_first_proposer import review_response
        p=dict(family='arithmetic',function='f',primary_line=5,reason='Review integer type.')
        for links,keep,cause in [([1,2],[2],'blank_line'),([999,2],[2],'out_of_bounds'),
                                 ([5,2],[2],'repeats_primary'),([2,2],[2],'repeats_link'),
                                 ([1,999],[],'blank_line')]:
            wire=json.dumps({'proposals':[dict(p,linked_lines=links)]})
            dropped=[]
            kept,rejected=review_response(wire,SOURCE,link_diagnostics=dropped)
            self.assertEqual(kept,[dict(p,linked_lines=keep)])
            self.assertEqual(rejected,[])
            self.assertEqual(dropped[0]['reason'],cause)
            strict,old_errors=review_response(wire,SOURCE,strict_links=True)
            self.assertFalse(strict); self.assertEqual(len(old_errors),1)

    def test_invalid_link_type_or_primary_rejects_entire_proposal(self):
        from contract_evidence.collection.source_first_proposer import review_response
        p=dict(family='arithmetic',function='f',primary_line=5,linked_lines=[2],reason='Review type.')
        for patch in ({'linked_lines':['2']},{'linked_lines':[2.0]},{'linked_lines':[True]},
                      {'linked_lines':[2,3,4]},{'primary_line':1},{'primary_line':999}):
            with self.subTest(patch=patch):
                kept,rejected=review_response(json.dumps({'proposals':[dict(p,**patch)]}),SOURCE)
                self.assertEqual(kept,[]);self.assertEqual(len(rejected),1)

    def test_envelope_and_duplicate_keys_rejected(self):
        from contract_evidence.collection.source_first_proposer import parse_proposals
        for answer in ('{}','x []','[{}, {}, {}, {}]','[{}]', '{"proposals":[]}', '{"proposals":[],"extra":1}', '[{"family":"x","family":"y"}]'):
            with self.assertRaises(ValueError):parse_proposals(answer,SOURCE)
