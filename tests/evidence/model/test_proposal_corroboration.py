import unittest

from contract_evidence.evidence.model.proposal_corroboration import refine_proposals


class ProposalCorroborationTests(unittest.TestCase):
    def setUp(self):
        self.lines = {'4': 'check(value);', '9': 'finish(value);', '17': 'event Growth(value);'}
        self.material = {'sources': [{'file': 'F', 'snapshot': 'abc', 'lines': self.lines}], 'cards': {'family': {
            'sites': [{'file':'F','line':4,'end_line':4,'association':['native_exact'],'code':'check(value)','links':[[4,'data',9]]}],
            'observations': [{'file':'F','lines':[4],'source':'analyzer','rule':'bounds'}]}}}
        static = {'file': 'F', 'snapshot': 'abc', 'line': 4, 'quote': self.lines['4'],
                  'origin': 'static_report_location', 'tool': 'analyzer', 'rule': 'bounds'}
        self.votes = {'id': 'r', 'snapshots': ['abc'], 'views': {'direct': ['family'], 'source': [], 'static': ['family']},
                      'agreement': ['family'], 'retained': ['family'],
                      'findings': {'family': {'votes': ['direct','static'], 'citations': [static]}}}
        self.primary = {'id': 'r', 'snapshots': ['abc'], 'primary':
                        {'family': 'family', 'operation': 4, 'observation': 'An inverted check rejects a valid completion.'}}
        self.factual = {'id': 'r', 'snapshots': ['abc'], 'facts': [], 'mapping': {}}
        self.report = {'id': 'r', 'snapshots': ['abc'], 'retained': [], 'findings': {}, 'unconfirmed': ['family'],
                       'pending': {'family': {'targeted_assessment': {'status':'INSUFFICIENT','reason':'unbound_source_fragment'}}}}
    def run_case(self):
        return refine_proposals(self.material,self.votes,self.primary,self.factual,self.report)
    def test_localized_diagnosis_corroborates_native_location_after_unbound_response(self):
        out = self.run_case()
        self.assertEqual(out['retained'], ['family'])
        self.assertEqual(out['findings']['family']['corroboration']['operation']['snapshot'],'abc')
        self.assertEqual(self.report['retained'], [])
    def test_an_unrelated_tool_location_is_not_corroboration(self):
        self.primary['primary']['operation']=17
        self.assertEqual(self.run_case()['retained'], [])
    def test_mismatched_snapshot_rejected(self):
        self.primary['snapshots']=['foreign']
        with self.assertRaises(ValueError):
            self.run_case()
    def test_unlocalized_direct_and_static_votes_lose_unrelated_source_witness(self):
        self.primary['primary']=None
        self.report['findings']['family']={'views':['direct','static'], 'admissible_witnesses':[
            {'origin':'full_source_supplement','witness':{'operation':{'file':'F','line':17,'quote':self.lines['17']},
                                                         'consequence':{'file':'F','line':17,'quote':self.lines['17']}}}]}
        self.report.update(retained=['family'],pending={},unconfirmed=[])
        self.assertEqual(self.run_case()['retained'], [])
    def test_refuted_location_is_not_reinstated(self):
        self.report['pending']['family']['targeted_assessment']={'status':'REFUTED','witness':{'operation':{'file':'F','line':4}}}
        self.assertEqual(self.run_case()['retained'], [])

    def test_one_tool_spanning_a_statement_does_not_confirm_a_different_expression(self):
        self.primary['primary']=None
        self.report['findings']['family']={'views':['direct','static'], 'admissible_witnesses':[
            {'origin':'full_source_supplement','witness':{'operation':{'file':'F','line':4,'quote':'value'},
                                                         'consequence':{'file':'F','line':9,'quote':'finish(value)'}}}]}
        self.report.update(retained=['family'],pending={},unconfirmed=[])
        self.assertEqual(self.run_case()['retained'], [])

    def test_entire_function_warning_does_not_localize_abstained_review(self):
        self.material['cards']['family']['observations'][0]['lines']=[4,9,17]
        self.assertEqual(self.run_case()['retained'], [])

    def test_two_separately_reviewed_identical_operation_effect_pairs_survive(self):
        self.primary['primary']=None
        self.report['findings']['family']={'views':['direct','static'], 'admissible_witnesses':[
            {'origin':origin,'witness':{'operation':{'file':'F','line':4,'quote':self.lines['4']},
                                        'consequence':{'file':'F','line':9,'quote':self.lines['9']}}}
            for origin in ('differential','full_source_supplement')]}
        self.report.update(retained=['family'],pending={},unconfirmed=[])
        self.assertEqual(self.run_case()['retained'], ['family'])

    def test_two_statements_on_same_line_do_not_reanchor_a_line_only_diagnosis(self):
        self.lines['4']='unrelated(); check(value);'
        self.votes['findings']['family']['citations'][0]['quote']=self.lines['4']
        self.assertEqual(self.run_case()['retained'], [])

    def test_repeated_anchor_text_cannot_support_a_line_only_diagnosis(self):
        self.lines['4']='if (check(value) || check(value)) {'
        self.votes['findings']['family']['citations'][0]['quote']=self.lines['4']
        self.assertEqual(self.run_case()['retained'], [])

    def test_native_site_in_different_file_cannot_bind_same_line(self):
        self.material['sources'].append({'file':'G','snapshot':'def','lines':{'28':'check(value);'}})
        for r in (self.votes,self.primary,self.factual,self.report):
            r['snapshots'].append('def')
        self.material['cards']['family']['sites'][0]['file']='G'
        self.assertEqual(self.run_case()['retained'], [])

    def test_factual_classification_requires_same_compiler_source_snapshot(self):
        self.factual['snapshots'] = ['changed-source']
        with self.assertRaises(ValueError):
            self.run_case()

    def test_factual_note_cannot_link_unrelated_files(self):
        self.primary['primary']=None
        self.material['sources'].append({'file':'G','snapshot':'two','lines':{'28':'unrelated();'}})
        for r in (self.votes,self.primary,self.factual,self.report):
            r['snapshots'].append('two')
        self.factual.update(mapping={'N1':'family'},facts=[dict(operation=4,consequence=28,observation='The result is incorrect.')])
        self.assertEqual(self.run_case()['retained'], [])

    def test_factual_endpoints_need_an_explicit_compiler_dependency(self):
        self.primary['primary']=None
        self.factual.update(mapping={'N1':'family'},facts=[dict(operation=4,consequence=17,observation='A side effect is skipped.')])
        self.assertEqual(self.run_case()['retained'], [])
        self.factual['facts'][0]['consequence']=9
        self.assertEqual(self.run_case()['retained'], ['family'])

    def test_two_sibling_calls_differ_from_one_dependency_chain(self):
        from contract_evidence.evidence.model.proposal_corroboration import line_has_one_operation
        self.assertFalse(line_has_one_operation('result = first() && second();'))
        self.assertFalse(line_has_one_operation('result = combine(a(), b());'))
        self.assertFalse(line_has_one_operation('result = a() + b();'))
        self.assertTrue(line_has_one_operation('result = wrap(call(value));'))
        self.assertTrue(line_has_one_operation('result = prepare(value).check();'))

    def test_same_claim_at_both_endpoints_without_a_verified_dependency(self):
        self.material['cards']['family']['sites'][0]['links']=[]
        self.primary['primary']=None
        self.report['findings']['family']={'views':['direct','static'], 'admissible_witnesses':[
            {'origin':origin,'witness':{'operation':{'file':'F','line':4,'quote':self.lines['4']},
                                        'consequence':{'file':'F','line':9,'quote':self.lines['9']}}}
            for origin in ('differential','full_source_supplement')]}
        self.report.update(retained=['family'],pending={},unconfirmed=[])
        self.assertEqual(self.run_case()['retained'], [])

    def test_sibling_function_values_cannot_bind_a_line_only_source_diagnosis(self):
        from contract_evidence.evidence.model.proposal_corroboration import line_has_one_operation
        self.assertFalse(line_has_one_operation('(foo)(x) + (bar)(y);'))
        self.assertFalse(line_has_one_operation('p = funcs[0](x) + funcs[1](y);'))
        self.assertTrue(line_has_one_operation('result = receiver.prepare(value)();'))
