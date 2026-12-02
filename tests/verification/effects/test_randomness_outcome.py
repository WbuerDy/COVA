"""Source/outcome correlation, not environmental presence or exploit proof."""
import copy
import importlib
import json
from pathlib import Path
import unittest

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.evidence.model.evidence_groups import select_packet
from tests.collection.test_candidate_discovery_randomness import compiler_record
from tests.evidence.protocol.test_evidence_grounded import answer

POLICY = 'local_random_outcome_v1'
LABELS = {'SWC-120':'Weak randomness from chain attributes.', 'no_target':'No target finding.'}


def fixture(body, *, visibility='private', prefix='', extra='', quote='blockhash(height)'):
    source = ('pragma solidity ^0.4.24;contract C{' + prefix +
              'function f(uint height,bool choose)' + visibility + ' returns(uint){' + body + '}' + extra + '}')
    item = compiler_record(source, reports=[('SWC-120', quote)])
    return item, grounded.prepare_evidence(item, LABELS)['packet']


def helper(test):
    try:
        return importlib.import_module('contract_evidence.verification.effects.evidence_random_outcome')
    except ModuleNotFoundError:
        test.fail('Candidate-bound randomness outcome policy is missing')


def review(packet, case=None):
    candidate = packet['candidates'][0]
    if case:
        value = answer(packet)
        claim = dict(mechanism='local_random_outcome', **case,
                     outcome_observation='The native hash supplies the returned random draw.')
    else:
        option = next(g for g in grounded.gap_options(packet, candidate) if g['kind'] in ('risk_relation', 'candidate_context'))
        value = answer(packet, risk='unknown', verdict='insufficient', missing=[dict(option, affects='risk')])
        claim = dict(mechanism='unestablished')
    value['checks'][candidate['id']]['randomness_claim'] = claim
    return value


class RandomOutcomeTests(unittest.TestCase):
    def cases(self, packet):
        return helper(self).policy(packet, packet['candidates'][0])['cases']

    def test_state_seed_overwritten_before_exit_has_no_random_outcome(self):
        _, packet = fixture('seed=uint(blockhash(height));seed=0;return 0;', prefix='uint seed;',
                            extra='function guess(uint n)public{if(n==seed){msg.sender.transfer(1);}}')
        self.assertEqual(self.cases(packet), [])

    def test_use_before_state_overwrite_and_copy_to_other_state_remain_possible(self):
        _, packet = fixture('seed=uint(blockhash(height));if(seed==height){msg.sender.transfer(1);}seed=0;return 0;',
                            prefix='uint seed;')
        self.assertIn('random_decision', {c['outcome_kind'] for c in self.cases(packet)})
        _, packet = fixture('seed=uint(blockhash(height));other=seed;seed=0;return 0;',
                            prefix='uint seed;uint other;')
        self.assertTrue(self.cases(packet))

    def test_return_or_opaque_exposure_before_overwrite_is_not_a_discard_certificate(self):
        for body in ('seed=uint(blockhash(height));if(choose){return seed;}seed=0;return 0;',
                     'seed=uint(blockhash(height));if(choose){return 0;}seed=0;return 0;',
                     'seed=uint(blockhash(height));msg.sender.call("");seed=0;return 0;'):
            _, packet = fixture(body, prefix='uint seed;')
            self.assertTrue(self.cases(packet))

    def test_require_and_assert_may_consume_seed_before_its_overwrite(self):
        for check in ('require(seed%2==0);', 'assert(seed%2==0);',
                      'uint copy=seed;require(copy%2==0);'):
            _, packet = fixture('seed=uint(blockhash(height));' + check +
                                'seed=0;msg.sender.transfer(1);return 0;', prefix='uint seed;')
            self.assertTrue(self.cases(packet))

    def test_private_direct_cast_arithmetic_and_alias_returns_are_possible(self):
        for body in ('return uint(blockhash(height));',
                     'uint x=uint(blockhash(height));return x%20;',
                     'uint x=uint(blockhash(height));uint y=x+height;return y%20;'):
            with self.subTest(body=body):
                _, packet = fixture(body)
                before = copy.deepcopy(packet)
                cases = self.cases(packet)
                self.assertTrue(cases)
                self.assertEqual({c['outcome_kind'] for c in cases}, {'returned_random_value'})
                for case in cases:
                    self.assertLessEqual(len(case['dependency_ids']), 8)
                    self.assertTrue(set(case['dependency_ids']) <= set(packet['candidates'][0]['evidence_ids']))
                self.assertEqual(packet, before)

    def test_discard_unused_overwrite_disjoint_branch_and_unrelated_effect_have_no_case(self):
        bodies = ('blockhash(height);return 0;',
                  'uint x=uint(blockhash(height));return 0;',
                  'uint x=uint(blockhash(height));x=7;return x;',
                  'uint x;if(choose){x=uint(blockhash(height));}else{return x;}return 0;',
                  'blockhash(height);msg.sender.transfer(1);return 0;')
        for body in bodies:
            with self.subTest(body=body):
                _, packet = fixture(body)
                self.assertEqual(self.cases(packet), [])
                grounded.parse_checks(json.dumps(review(packet)), packet, LABELS, assessment_policy=POLICY)

    def test_source_guard_can_select_literal_return_and_native_payout(self):
        for body in ('uint x=uint(blockhash(height));if(x%5==0){return 1;}else{return 0;}',
                     'uint x=uint(blockhash(height));if(x==height){msg.sender.transfer(1);}return 0;'):
            _, packet = fixture(body)
            self.assertIn('random_decision', {c['outcome_kind'] for c in self.cases(packet)})

    def test_nonnative_same_name_ambiguous_calls_and_opaque_return_are_unresolved(self):
        for body, extra in (
            ('uint x=uint(blockhash(height));uint y=uint(blockhash(height));return x;', ''),
            ('return opaque(uint(blockhash(height)));', 'function opaque(uint x)internal returns(uint){return 0;}')):
            _, packet = fixture(body, extra=extra)
            self.assertEqual(self.cases(packet), [])
        _, packet = fixture('return uint(blockhash(height));',
            extra='function blockhash(uint x)internal returns(bytes32){return bytes32(x);}')
        self.assertEqual(self.cases(packet), [])

    def test_actual_discarded_hash_cannot_pair_source_with_constant_return(self):
        row=json.loads(Path('work/elsa-rare-20261110/candidate-control-revision-v7/rows/blockhash_discarded.json').read_text())
        packet=select_packet(row['evidence_packet'], ['C1'])
        self.assertEqual(self.cases(packet), [])
        old=dict(checks={'C1':row['checks'][0]['assessment']})
        grounded.parse_checks(json.dumps(old),packet,LABELS)
        with self.assertRaises(ValueError):
            grounded.parse_checks(json.dumps(old),packet,LABELS,assessment_policy=POLICY)
        old['checks']['C1']['randomness_claim']=dict(mechanism='local_random_outcome',source_id='O1',
            outcome_id='G1',outcome_kind='returned_random_value',dependency_ids=['O1','G1'],outcome_observation='It returns zero.')
        with self.assertRaises(ValueError):
            grounded.parse_checks(json.dumps(old),packet,LABELS,assessment_policy=POLICY)
        grounded.parse_checks(json.dumps(review(packet)),packet,LABELS,assessment_policy=POLICY)

    def test_claim_correlation_replay_and_model_visible_contract(self):
        _, packet=fixture('uint x=uint(blockhash(height));return x%20;')
        case=self.cases(packet)[0];value=review(packet,case)
        checks,_=grounded.parse_checks(json.dumps(value),packet,LABELS,assessment_policy=POLICY)
        grounded.selection_data(packet,checks,LABELS,assessment_policy=POLICY)
        for field,bad in [('source_id','G1'),('outcome_id',case['source_id']),('dependency_ids',case['dependency_ids']*2),('outcome_observation',''),('outcome_observation','x\n')]:
            changed=copy.deepcopy(value);changed['checks']['C1']['randomness_claim'][field]=bad
            with self.assertRaises(ValueError):grounded.parse_checks(json.dumps(changed),packet,LABELS,assessment_policy=POLICY)
        messages=grounded.render(packet,LABELS,'',assessment_policy=POLICY)
        self.assertIn(POLICY,json.dumps(messages));self.assertIn('outcome_observation',json.dumps(messages))
        self.assertGreater(grounded.output_reserve(packet,assessment_policy=POLICY),grounded.output_reserve(packet))
        with self.assertRaises(ValueError):grounded.parse_checks(json.dumps(value),packet,LABELS)
        with self.assertRaises(ValueError):grounded.response_format(packet,LABELS,assessment_policy='unknown_policy')


class RandomOutcomeRuntimeTests(unittest.TestCase):
    def test_new_runtime_corrects_missing_claim_and_replays_policy_without_downgrade(self):
        from tests.evidence.runtime.test_evidence_grounded_runtime import GroundedRuntimeTests
        from contract_evidence.evidence.model.evidence_groups import expand_packet
        from contract_evidence.evidence.runtime.evidence_supplement import EvidenceCache, validate_history
        from scripts.experiments.run_smartbugs_evidence import validate_model_boundary
        item, _ = fixture('return uint(blockhash(height));')
        def reply(data, number):
            packet = expand_packet(data['evidence'])
            if number == 1:
                return answer(packet)
            case = data['reasoning_cards'][0]['randomness_outcomes']['cases'][0]
            return review(packet, case)
        row, calls = GroundedRuntimeTests.run_case(self, item, reply, LABELS, full_report=True)
        self.assertEqual(row.get('assessment_policy'), POLICY)
        self.assertEqual((row['status'], len(calls)), ('ok', 2))
        self.assertEqual(row['checks'][0]['verdict'], 'supported')
        cache = EvidenceCache()
        validate_model_boundary(row, LABELS, record=item, cache=cache)
        validate_history(row, LABELS, cache=cache)
        for replacement in (None, 'unknown_policy'):
            bad = copy.deepcopy(row)
            if replacement is None: bad.pop('assessment_policy')
            else: bad['assessment_policy'] = replacement
            with self.assertRaises(ValueError):validate_model_boundary(bad,LABELS,record=item,cache=cache)
            with self.assertRaises(ValueError):validate_history(bad,LABELS,cache=cache)
        from contract_evidence.common.schema import digest
        bad=copy.deepcopy(row)
        bad['request_plan']['candidate_output_tokens']-=1
        bad['request_plan_sha256']=digest(bad['request_plan'])
        with self.assertRaises(ValueError):validate_model_boundary(bad,LABELS,record=item,cache=cache)

    def test_premise_comparison_reconstructs_new_claims_and_preserves_prediction(self):
        from contract_evidence.evidence.runtime import evidence_selection_comparison as comparison
        from contract_evidence.evidence.runtime import evidence_selection
        _, packet = fixture('return uint(blockhash(height));')
        case=helper(self).policy(packet,packet['candidates'][0])['cases'][0]
        checks,_=grounded.parse_checks(json.dumps(review(packet,case)),packet,LABELS,assessment_policy=POLICY)
        data,_,_=comparison.request_contract(packet,checks,LABELS,assessment_policy=POLICY)
        self.assertEqual(data['group_checks']['C1']['assessment'],checks[0]['assessment'])
        response=json.dumps(dict(comparisons={'C1':dict(premise_status='established',
            observation='The source returns a local random draw.',evidence=checks[0]['evidence'])},candidate_id='C1'))
        prediction=evidence_selection.parse_selection(response,packet,checks,LABELS,
            selection_policy=comparison.POLICY,assessment_policy=POLICY)
        self.assertEqual(prediction['evidence'],checks[0]['evidence'])


class RandomOutcomeFlowCoverageTests(unittest.TestCase):
    cases = RandomOutcomeTests.cases
    def test_nested_singleton_tuple_and_state_rng_without_payout(self):
        _, packet = fixture('uint x=uint(blockhash(height));return uint((x/2))%20;')
        self.assertTrue(self.cases(packet))

    def test_state_rng_without_payout(self):
        _, packet = fixture('stored=uint(keccak256(blockhash(height),now));return 0;', prefix='uint stored;')
        self.assertIn('random_state_value', {c['outcome_kind'] for c in self.cases(packet)})

    def test_field_sensitive_overwrite_and_eight_fact_gap(self):
        prefix='struct S{uint a;uint b;}S stored;'
        _, packet=fixture('stored.a=uint(blockhash(height));stored.b=7;return stored.b;',prefix=prefix)
        self.assertFalse(any(c['outcome_kind']=='returned_random_value' for c in self.cases(packet)))
        chain='uint a=uint(blockhash(height));'+''.join('uint '+chr(98+i)+'='+chr(97+i)+';' for i in range(9))+'return j;'
        _,packet=fixture(chain)
        bound=helper(self).policy(packet,packet['candidates'][0])
        self.assertEqual(bound['cases'],[])
        self.assertIn('dependency_exceeds_eight_facts',bound['unresolved_scope'])


class RandomOutcomeBoundaryTests(unittest.TestCase):
    def test_every_met_status_requires_case_and_absence_does_not_enable_refutation(self):
        _,packet=fixture('blockhash(height);return 0;')
        schema=grounded.response_format(packet,LABELS,assessment_policy=POLICY)
        choices=schema['json_schema']['schema']['properties']['checks']['properties']['C1']['anyOf']
        self.assertEqual({c['properties']['risk_status']['enum'][0] for c in choices},{'unknown'})
        _,packet=fixture('uint x=uint(blockhash(height));if(choose){return x;}return 0;')
        schema=grounded.response_format(packet,LABELS,assessment_policy=POLICY)
        for choice in schema['json_schema']['schema']['properties']['checks']['properties']['C1']['anyOf']:
            if choice['properties']['risk_status']['enum']==['met']:
                self.assertIn('randomness_claim',choice['required'])
                self.assertIn('anyOf',choice['properties']['randomness_claim'])

    def test_deferred_assignment_cannot_be_read_or_claimed(self):
        _,packet=fixture('uint x=uint(blockhash(height));return x;')
        candidate=packet['candidates'][0]
        assignment=next(f['id'] for f in packet['evidence'] if f.get('operation')=='write')
        candidate['evidence_ids'].remove(assignment)
        candidate['deferred_evidence_ids']=[assignment]
        bound=helper(self).policy(packet,candidate)
        self.assertEqual(bound['cases'],[])
        self.assertIn('deferred_candidate_context',bound['unresolved_scope'])

    def test_compact_grammar_accepts_correlated_claim_and_unknown_but_rejects_false_pair(self):
        import xgrammar as xgr
        from contract_evidence.evidence.runtime.evidence_inference import output_constraint
        for body in ('return uint(blockhash(height));','blockhash(height);return 0;'):
            _,packet=fixture(body)
            bound=helper(self).policy(packet,packet['candidates'][0])
            value=review(packet,bound['cases'][0] if bound['cases'] else None)
            schema=grounded.response_format(packet,LABELS,assessment_policy=POLICY)
            wire=output_constraint(schema,'compact_grammar')
            compiled=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(
                xgr.Grammar.from_ebnf(wire['structured_outputs']['grammar']))
            # Match the schema's field order, which is the actual generation order.
            def ordered(value, schema):
                if 'anyOf' in schema:
                    import jsonschema
                    schema=next(s for s in schema['anyOf'] if jsonschema.Draft202012Validator(s).is_valid(value))
                if isinstance(value,dict):return {k:ordered(value[k],v) for k,v in schema['properties'].items()}
                if isinstance(value,list):return [ordered(v,schema.get('prefixItems',[])[i] if i<len(schema.get('prefixItems',[])) else schema['items']) for i,v in enumerate(value)]
                return value
            value=ordered(value,schema['json_schema']['schema'])
            self.assertTrue(xgr.GrammarMatcher(compiled).accept_string(json.dumps(value,separators=(',',':'))))
            bad=copy.deepcopy(value)
            bad['checks']['C1']['randomness_claim']['source_id']='G1'
            self.assertFalse(xgr.GrammarMatcher(compiled).accept_string(json.dumps(bad,separators=(',',':'))))

    def test_bare_void_return_is_not_a_concrete_random_outcome(self):
        item=compiler_record('pragma solidity ^0.4.24;contract C{function f(uint height)private{'
            'uint x=uint(blockhash(height));if(x>0){return;}return;}}',reports=[('SWC-120','blockhash(height)')])
        packet=grounded.prepare_evidence(item,LABELS)['packet']
        self.assertEqual(helper(self).policy(packet,packet['candidates'][0])['cases'],[])

    def test_aggregate_overwrite_kills_old_member_definition_at_return(self):
        _,packet=fixture('stored.a=uint(blockhash(height));stored=S(0,0);return stored.a;',
            prefix='struct S{uint a;uint b;}S stored;')
        bound=helper(self).policy(packet,packet['candidates'][0])
        self.assertFalse(any(c['outcome_kind']=='returned_random_value' for c in bound['cases']))

    def test_candidate_shared_reference_permission_matches_expanded_view(self):
        _,packet=fixture('return uint(blockhash(height));')
        expected=helper(self).policy(packet,packet['candidates'][0])
        packet['schema_version']=2
        packet['evidence_sets']=[dict(id='E1',evidence_ids=packet['candidates'][0]['evidence_ids'])]
        packet['candidates'][0]['evidence_ids']=[]
        packet['candidates'][0]['evidence_set_ids']=['E1']
        self.assertEqual(helper(self).policy(packet,packet['candidates'][0]),expected)

    def test_discarded_repeat_read_does_not_reuse_preceding_assignment_container(self):
        _,packet=fixture('uint x=block.number;block.number;return x;',quote='block.number')
        sources=[f for f in packet['evidence'] if f.get('expression')==dict(kind='builtin',role='block_number')]
        discarded=max(sources,key=lambda f:f['order'])['id']
        cases=helper(self).policy(packet,packet['candidates'][0])['cases']
        self.assertFalse(any(c['source_id']==discarded for c in cases))

    def test_history_cannot_downgrade_new_policy_even_without_randomness_candidates(self):
        from tests.evidence.runtime.test_evidence_grounded_runtime import GroundedRuntimeTests
        from tests.evidence.protocol.test_evidence_reasoning import ignored,LABELS as all_labels
        from contract_evidence.evidence.model.evidence_groups import expand_packet
        from contract_evidence.evidence.runtime.evidence_supplement import EvidenceCache,validate_history
        from contract_evidence.common.schema import digest
        row,_=GroundedRuntimeTests.run_case(self,ignored(),lambda data,n:answer(expand_packet(data['evidence'])),full_report=True)
        cache=EvidenceCache();validate_history(row,all_labels,cache=cache)
        bad=copy.deepcopy(row);bad.pop('assessment_policy');bad['request_plan'].pop('assessment_policy')
        bad['request_plan_sha256']=digest(bad['request_plan'])
        with self.assertRaises(ValueError):validate_history(bad,all_labels,cache=cache)

    def test_dynamic_cell_identity_is_not_stable_across_index_writes_or_alias_overwrites(self):
        for replacement in ('i=1;', 'values[0]=0;'):
            _,packet=fixture('uint[2] memory values;uint i=0;values[i]=uint(blockhash(height));'+replacement+'return values[i];')
            bound=helper(self).policy(packet,packet['candidates'][0])
            self.assertEqual(bound['cases'],[])
            self.assertIn('dynamic_cell_binding',bound['unresolved_scope'])

    def test_nonrandomness_instruction_unchanged_while_policy_metadata_is_bound(self):
        from tests.evidence.protocol.test_evidence_reasoning import ignored,LABELS as all_labels
        packet=grounded.prepare_evidence(ignored(),all_labels)['packet']
        self.assertEqual(grounded.instruction(packet,assessment_policy=POLICY),grounded.instruction(packet))
        data=json.loads(grounded.render(packet,all_labels,'',assessment_policy=POLICY)[1]['content'])
        self.assertEqual(data['assessment_policy'],POLICY)

    def test_delete_and_exhaustive_branch_overwrite_kill_scalar_source(self):
        for overwrite in ('delete x;', 'if(choose){x=0;}else{x=1;}'):
            _,packet=fixture('uint x=uint(blockhash(height));'+overwrite+'return x;')
            self.assertEqual(helper(self).policy(packet,packet['candidates'][0])['cases'],[])

    def test_memory_alias_cannot_hide_definite_cell_overwrite(self):
        _,packet=fixture('uint[2] memory values;uint[2] memory aliasValues=values;'
            'values[0]=uint(blockhash(height));aliasValues[0]=0;return values[0];')
        self.assertEqual(helper(self).policy(packet,packet['candidates'][0])['cases'],[])
