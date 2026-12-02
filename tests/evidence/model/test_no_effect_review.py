import json
import unittest

from contract_evidence.evidence.model import no_effect_review as review


class NoEffectReviewTests(unittest.TestCase):
    material = {
        'cards': {'blind_leak': 'earlier diagnosis'},
        'sources': [{'file': 'F1', 'compiler': '0.6.12', 'snapshot': 'private_digest', 'lines': {
            '1': 'contract Example {', '2': '    uint private constant oldValue = 0;',
            '3': '    function info() internal view returns(bytes memory) {',
            '4': '        this;', '5': '        return msg.data;', '6': '    }', '7': '}'}},
            {'file': 'F2', 'compiler': '0.6.12', 'snapshot': 'second_digest',
             'lines': {'120': 'contract Derived is Example {}'}}]}
    site = dict(site_id='M_private_nomination', category='SWC-135', file='F1', line=2,
                quote='    uint private constant oldValue = 0; // internal', display_quote='    uint private constant oldValue = 0;',
                column_start=4, column_end=38, native=[dict(basis='solc:unreferenced_private_constant',
                observation='private_native_reason', ast_id=21)], source_model=[{'reason':'private_model_vote'}])

    def test_source_only_scope_and_return_bound_locators(self):
        messages, schema = review.blind(self.material)
        self.assertEqual(schema['properties']['observations']['maxItems'], 4)
        source = messages[1]['content']
        self.assertIn('contract Derived', source)
        self.assertNotIn('private_digest', source)
        self.assertNotIn('blind_leak', source)
        row = dict(line=2, quote='oldValue', reason='The private constant neither supplies a value nor exposes an ABI.')
        raw = json.dumps({'observations': [row,dict(row,line=5),dict(row,quote=' ')]})
        result = review.parse_blind(raw,self.material)
        self.assertEqual(result['observations'], [dict(row, category='SWC-135', file='F1', snapshot='private_digest')])
        self.assertEqual(len(result['rejected']), 2)
        self.assertEqual(review.parse_blind('{"observations":[]}', self.material), {'observations':[],'rejected':[]})
        with self.assertRaises(ValueError):
            review.parse_blind(json.dumps({'observations':[row]*5}), self.material)

    def test_target_questions_alternative_uses_and_hides_first_review(self):
        messages, schema = review.target(self.material,[self.site])
        prompt = str(messages)
        for needle in ('oldValue','contract Derived','ABI','storage layout','assembly','mutability'):
            self.assertIn(needle,prompt)
        for secret in ('M_private_nomination','blind_leak','private_digest','private_native_reason','private_model_vote'):
            self.assertNotIn(secret,prompt)
        self.assertEqual(schema['properties']['decision']['enum'], ['supported','insufficient'])
        self.assertNotIn('site_id',schema['properties'])
        with self.assertRaises(ValueError):
            review.target(self.material,[dict(self.site,line=5)])
        with self.assertRaises(ValueError):
            review.target(self.material,[self.site,self.site])

    def test_target_quote_must_be_visible_exact_and_overlap_selected_declaration(self):
        raw = lambda decision,quote: json.dumps(dict(decision=decision,quote=quote,reason='No observed use.'))
        expected = dict(site_id=self.site['site_id'],quote='oldValue',reason='No observed use.')
        self.assertEqual(review.parse_target(raw('supported','oldValue'),[self.site]), [expected])
        self.assertEqual(review.parse_target(raw('insufficient',''),[self.site]), [])
        for bad in ('return msg.data','internal','', ';','Value'):
            self.assertEqual(review.parse_target(raw('supported', bad),[self.site]), [])
        with self.assertRaises(ValueError):
            review.parse_target(raw('retained','oldValue'),[self.site])

    def test_target_can_inspect_scoped_compiler_equivalence_without_digest_or_native_verdict(self):
        technical = dict(basis='solc:unchanged_compiled_declaration', unchanged_build_sha256='b' * 64,
                         observation='opaque native assessment')
        def evidence_for(fact):
            messages, _ = review.target(self.material, [dict(self.site, native=[fact])])
            return json.loads(messages[1]['content'].split('\nReview occurrence\n')[1])
        observations = evidence_for(technical)['compiler_observations']
        self.assertEqual(len(observations), 1)
        for item in ('this build', 'ABI', 'creation bytecode', 'runtime bytecode', 'source metadata hash'):
            self.assertIn(item, observations[0])
        self.assertNotIn('opaque native assessment', observations[0])
        self.assertNotIn('b' * 64, observations[0])
        self.assertNotIn('compiler_observations', evidence_for(dict(technical, unchanged_build_sha256=None)))
