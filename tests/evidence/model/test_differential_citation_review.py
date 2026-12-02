import unittest
from copy import deepcopy

from contract_evidence.evidence.model.differential_citation_review import review


class DifferentialCitationReviewTests(unittest.TestCase):
    def setUp(self):
        self.material = dict(sources=[dict(file='F1', snapshot='abc', offset=0,
                                          lines={'1': 'first();', '2': 'second();'})],
                             cards={'example': dict(sites=[], observations=[])})
        self.factual = dict(id='sample', facts=[], mapping={})
        self.op = dict(file='F1', line=2, quote='second();')
        self.witness = dict(operation=self.op, consequence=self.op, cause='a cause',
                            effect='an effect', comparison='a comparison')
        self.finding = dict(basis='corroborated_causal_witness', independent_witness=self.witness,
                            citations=[dict(file='F1', line=1, quote='first();', snapshot='abc',
                                            origin='source_diagnosis', claim='source observation')],
                            admissible_witnesses=[dict(origin='differential', witness=self.witness)])
        self.report = dict(id='sample', snapshots=['abc'], findings={'example': self.finding},
                           retained=['example'], pending={}, unconfirmed=[])

    def apply(self):
        return review(self.material, self.report, self.factual)

    def test_sole_witness_at_an_unrelated_site_goes_back_to_pending(self):
        before = deepcopy(self.report)
        result = self.apply()
        self.assertEqual([], result['retained'])
        self.assertEqual(['example'], result['unconfirmed'])
        self.assertEqual(self.finding, result['pending']['example']['previous_finding'])
        self.assertEqual(before, self.report)

    def test_classified_source_fact_at_the_same_operation_supports_witness(self):
        self.factual.update(mapping={'N1': 'example'}, facts=[dict(operation=2, consequence=2,
                                                                   observation='a classified source observation')])
        self.assertEqual(self.apply()['retained'], ['example'])
        self.factual['mapping']['N1'] = 'another'
        self.assertEqual(self.apply()['retained'], [])

    def test_static_multiline_warning_is_not_independent_site_evidence(self):
        self.finding['citations'] = [dict(self.op, snapshot='abc', origin='static_report_location',
                                         rule='rule', tool='test')]
        obs = dict(lines=[1, 2], source='test', rule='rule', file='F1')
        self.material['cards']['example']['observations'] = [obs]
        self.assertEqual(self.apply()['retained'], [])
        obs['lines'] = [2]
        self.assertEqual(self.apply()['retained'], ['example'])

    def test_stale_witness_is_rejected_and_foreign_quotes_do_not_match(self):
        self.finding['citations'][0]['line'] = 2
        with self.assertRaises(ValueError):
            self.apply()

    def test_unestablished_witness_does_not_displace_separate_native_proof(self):
        self.witness['effect'] = 'not_established'
        native = dict(origin='native_cluster', witness=dict(ast_id=7))
        self.finding['admissible_witnesses'].append(native)
        kept = self.apply()['findings']['example']
        self.assertEqual(kept['admissible_witnesses'], [native])
        self.assertIsNone(kept['independent_witness'])

    def test_only_compiler_linked_consequence_can_supply_an_independent_location(self):
        self.witness['consequence'] = dict(file='F1', line=1, quote='first();')
        self.assertEqual(self.apply()['retained'], [])
        card = self.material['cards']['example']
        card['sites'] = [dict(file='F1', line=2, end_line=2, association=['native_exact'],
                              links=[[2, 'data', 1]])]
        self.assertEqual(self.apply()['retained'], ['example'])
        card['sites'][0]['links'] = [[1, 'data', 2]]
        self.assertEqual(self.apply()['retained'], [])

    def test_sibling_operations_on_one_line_cannot_bind_a_whole_line_note(self):
        self.material['sources'][0]['lines']['2'] = self.op['quote'] = 'second(); third();'
        self.factual.update(mapping={'N1': 'example'}, facts=[dict(operation=2, consequence=2,
                                                                   observation='a source observation')])
        self.assertEqual(self.apply()['retained'], [])

    def test_shared_line_does_not_identify_which_arithmetic_operator_was_reviewed(self):
        family = 'arithmetic'
        self.material['cards'][family] = self.material['cards'].pop('example')
        self.report.update(retained=[family], findings={family: self.finding})
        citation = self.finding['citations'][0]
        citation.update(line=2, claim='The divisor can be zero.')
        for line, expected in (
                ('result = amount * scale / denominator;', []),
                ('result += fee + cost;', []),
                ('result = amount / denominator; // scale * 2', [family]),
                ('result = amount ** power;', [family]),
                ('result += 2e+4;', [family]),
                ('require(amount / denominator > 0, "odd + % *");', [family])):
            with self.subTest(line=line):
                self.material['sources'][0]['lines']['2'] = self.op['quote'] = citation['quote'] = line
                self.assertEqual(self.apply()['retained'], expected)

    def test_each_differential_proof_is_checked_and_retry_is_idempotent(self):
        other = deepcopy(self.witness)
        other['operation'] = other['consequence'] = dict(file='F1', line=1, quote='first();')
        self.finding['admissible_witnesses'].append(dict(origin='differential', witness=other))
        result = self.apply()
        kept = result['findings']['example']
        self.assertEqual(kept['admissible_witnesses'], [dict(origin='differential', witness=other)])
        self.assertEqual(kept['independent_witness'], other)
        self.assertEqual(review(self.material, result, self.factual), result)

    def test_foreign_fact_snapshots_and_aliased_files_cannot_cross_bind(self):
        self.factual['snapshots'] = ['wrong']
        with self.assertRaises(ValueError):
            self.apply()
        self.material['sources'].append(dict(file='F2', snapshot='abc', offset=2,
                                            lines={'3': 'first();', '4': 'second();'}))
        self.report['snapshots'] = self.factual['snapshots'] = ['abc', 'abc']
        self.finding['citations'][0].update(file='F2', line=4, local_line=2, quote='second();')
        self.assertEqual(self.apply()['retained'], [])

    def test_inherited_recovery_validates_the_embedded_differential_witness(self):
        self.report['findings']['example'] = dict(basis='omitted_differential_witness_with_source_observation',
            witness=self.witness, source_snapshot=['abc'], corroboration=['source_diagnosis'])
        self.assertEqual(self.apply()['retained'], ['example'])
        self.witness['comparison'] = 'same_root'
        self.assertEqual(self.apply()['retained'], [])
