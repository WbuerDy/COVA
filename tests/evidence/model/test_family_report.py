import unittest


class ContractReportTests(unittest.TestCase):
    def test_disputed_lead_needs_a_resolved_source_citation(self):
        from contract_evidence.evidence.model import ranked_review
        refs = {'L3', 'E1'}
        raw = '{"verdict":"supported","support":["E1"],"counter":[],"gap":"none"}'
        self.assertTrue(ranked_review.confirmed_dispute(raw, refs))
        for other in (raw.replace('E1','L7'), raw.replace('none','control_or_guard'), raw.replace('"E1"','')):
            self.assertFalse(ranked_review.confirmed_dispute(other, refs))

    def test_competitive_rank_uses_exact_source_snapshot_and_anonymizes_multi_file_input(self):
        from contract_evidence.common.schema import source_digest
        from contract_evidence.evidence.model.ranked_review import ranked_messages
        first, second = 'contract A {} // hidden_note', 'contract B {}'
        material = dict(sources=[dict(file='F1',snapshot=source_digest(first)),
                                 dict(file='F2',snapshot=source_digest(second))],
                        cards={'custom':dict(definition='custom property')})
        record = dict(filename='private_a.sol',source=first,dependencies={'private_b.sol':second})
        messages, order = ranked_messages(material, record)
        self.assertEqual(order, ['custom'])
        self.assertIn('contract B', str(messages))
        for hidden in ('hidden_note','private_a','private_b'):
            self.assertNotIn(hidden, str(messages))
        with self.assertRaises(ValueError):
            ranked_messages(material, dict(record, source='contract C {}'))

    def test_numbered_source_keeps_program_order_after_json_keys_are_sorted(self):
        from contract_evidence.evidence.model.family_report import numbered_source
        source = dict(file='F1', compiler=None, lines={'1':'start', '10':'end', '2':'body'})
        text = numbered_source(dict(sources=[source]))
        self.assertLess(text.index('2 | body'), text.index('10 | end'))

    def test_rank_requires_matching_source_and_confirmation_to_add_a_candidate(self):
        from contract_evidence.evidence.model import factual_review as review
        pool = ['custom', 'other', 'third']
        lines = {1, 3}
        with self.assertRaises(ValueError):
            review.parse_lead('{"observation":"claim","line":2,"lead":"other"}', pool, lines)
        self.assertIsNone(review.parse_lead('{"observation":"no direct error","line":0,"lead":null}', pool, lines))
        with self.assertRaises(ValueError):
            review.parse_confirmation('{"evidence":"claim","line":2,"decision":"supported"}', lines)
        self.assertEqual(review.final_families(['custom','third'], 'other', False), ['custom','third'])
        self.assertEqual(review.final_families(['custom','third'], 'other', True), pool)

    def test_blind_fact_request_never_lists_proposals(self):
        from contract_evidence.evidence.model import factual_review as review
        material = dict(sources=[dict(file='F1', compiler=None, snapshot='test',
                                      lines={'3':'uint n;', '8':'n = 7;'})],
                        cards={'custom_proposal': dict(family='custom_proposal', definition='test definition',
                                                       subtypes={}, observations=[], sites=[])})
        self.assertNotIn('custom_proposal', str(review.fact_messages(material, guided=False)))
        self.assertIn('custom_proposal', str(review.fact_messages(material, guided=True)))

    def test_only_facts_with_source_citations_can_enter_classification(self):
        from contract_evidence.evidence.model import factual_review as review
        result = review.parse_facts(
            '{"facts":[{"operation":3,"consequence":8,"observation":"n is assigned twice"},'
            '{"operation":3,"consequence":5,"observation":"unsupported citation"}]}', {3,8})
        self.assertEqual([f['operation'] for f in result['facts']], [3])
        self.assertEqual(result['invalid_facts'], 1)

    def test_classification_can_reject_a_finding_and_confirm_several_families(self):
        from contract_evidence.evidence.model import factual_review as review
        categories = ['custom_one','custom_two']
        result = review.parse_mapping('{"N1":"custom_one","N2":null,"N3":"custom_two"}', 3, categories)
        self.assertEqual(result['retained'], categories)
        for raw in ('{"N1":"custom_one"}', '{"N1":"missing","N2":null,"N3":null}'):
            with self.assertRaises(ValueError):
                review.parse_mapping(raw, 3, categories)

    def test_omissions_remain_unconfirmed_and_multi_label_is_allowed(self):
        from contract_evidence.evidence.model.family_report import parse_report
        labels=['custom_1','custom_2','custom_3']
        report=parse_report('{"retained":["custom_2","custom_1"]}',labels)
        self.assertEqual(report['retained'], ['custom_2','custom_1'])
        self.assertEqual(report['unconfirmed'], ['custom_3'])
        for text in ('{"retained":["unknown"]}','{"retained":["custom_1","custom_1"]}'):
            with self.assertRaises(ValueError):
                parse_report(text,labels)

    def test_different_operations_on_one_line_are_not_merged(self):
        from contract_evidence.evidence.model.family_report import contract_view
        def site(start,end):
            return dict(file='F1',line=2,end_line=2,start=start,end=end,code='a',
                        association=['native_exact'],guards=[],links=[],declaration_links=[],nearby_writes=[])
        def card(family, sites):
            return dict(family=family, definition=family, subtypes={}, observations=[], sites=sites)
        view=contract_view([card('one',[site(4,5)]),card('two',[site(8,9)]),card('three',[site(4,5)])],scoped=True)
        refs={row['family']:row['operations'] for row in view['hypotheses']}
        self.assertEqual(refs['one'],refs['three'])
        self.assertNotEqual(refs['one'],refs['two'])
