"""Source-derived partial rechecks must preserve unchanged accepted decisions."""
import copy
import json
import unittest
from unittest.mock import patch

from contract_evidence.evidence.protocol import evidence_grounded as g
from contract_evidence.evidence.model.evidence_groups import expand_packet, select_packet
from scripts.experiments.run_smartbugs_evidence import validate_model_boundary
from tests.evidence.protocol.test_evidence_grounded import answer, selection_answer
import tests.evidence.runtime.test_evidence_grounded_runtime as runtime
from tests.evidence.model.test_evidence_packet import record, LABELS
from contract_evidence.evidence.runtime import evidence_supplement as supplements


def item():
    source = ('contract C {uint amount;function set() public {amount=1;}'
              'function withdraw() public {msg.sender.call.value(amount)("");amount=0;}'
              'function other() public {msg.sender.call("");}}')
    return record(source, [('SWC-107', 'msg.sender.call.value(amount)("")'),
                           ('SWC-104', 'msg.sender.call("")')])


class SelectiveSupplementTests(unittest.TestCase):
    def test_unknown_policy_is_rejected_even_before_any_model_call(self):
        row,_=runtime.GroundedRuntimeTests().run_case(item(),lambda *a:self.fail('Unexpected call'),LABELS,dry_run=True)
        row['supplement_policy']='silently_skip_checks'
        with self.assertRaises(ValueError):validate_model_boundary(row,LABELS,record=item())


    def test_two_rounds_and_multiple_groups_replay_partial_checks(self):
        source = ('library L {function sub(uint a,uint b) internal returns(uint){require(a>=b);return a-b;}}'
                  'contract C {uint amount;function set() public {amount=1;}'
                  'function withdraw() public {msg.sender.call.value(L.sub(amount,1))("");amount=0;}'
                  'function other() public {msg.sender.call("");}'
                  'function last() public {msg.sender.call.value(3)("");}}')
        value = record(source, [('SWC-107','msg.sender.call.value(L.sub(amount,1))("")'),
                                ('SWC-104','msg.sender.call("")'),
                                ('SWC-104','msg.sender.call.value(3)("")')])
        rounds = {}; scopes=[]
        def reply(data, n):
            if 'group_checks' in data:return selection_answer(data, 'C1')
            p=expand_packet(data['evidence']); scopes.append([c['id'] for c in p['candidates']]); checks={}
            for c in p['candidates']:
                q=select_packet(p,[c['id']]); count=rounds.get(c['id'],0);rounds[c['id']]=count+1
                if c['category']=='SWC-107' and count<2:
                    kind='report' if count==0 else 'library_summary'
                    fact=next(f['id'] for f in q['evidence'] if f['kind']==kind)
                    result=answer(q,protection='unknown',verdict='insufficient',missing=[dict(
                        kind='candidate_context' if count==0 else 'library_body',evidence_id=fact,affects='protection')])
                else:result=answer(q)
                checks.update(result['checks'])
            return dict(checks=checks)
        row,_=runtime.GroundedRuntimeTests().run_case(value,reply,LABELS,max_output_tokens=2000)
        self.assertEqual(row['status'],'ok')
        self.assertGreater(len(row['groups']),1)
        self.assertEqual(len(row['evidence_versions']),3)
        self.assertEqual(rounds,{'C1':3,'C2':1,'C3':1})
        self.assertEqual([s['review_from_version'] for s in row['supplements']],[0,1])
        validate_model_boundary(row,LABELS,record=value)

    def run_partial(self, repair=False):
        initial = {}; scopes = []
        def reply(data, n):
            if 'group_checks' in data: return selection_answer(data, 'C1')
            p = expand_packet(data['evidence']); scopes.append([c['id'] for c in p['candidates']])
            checks = {}
            for c in p['candidates']:
                q = select_packet(p, [c['id']])
                if n == 1 and c['category'] == 'SWC-107':
                    self.assertTrue(c['deferred_evidence_ids'])
                    report = next(f['id'] for f in q['evidence'] if f['kind'] == 'report')
                    value = answer(q, protection='unknown', verdict='insufficient', missing=[
                        dict(kind='candidate_context', evidence_id=report, affects='protection')])
                else:
                    value = answer(q)
                checks.update(value['checks'])
            if n == 1: initial.update(copy.deepcopy(checks))
            if repair and n == 2: return {'checks': {}}
            return dict(checks=checks)
        row, calls = runtime.GroundedRuntimeTests().run_case(item(), reply, LABELS)
        return row, calls, initial, scopes

    def test_only_changed_view_is_rechecked_and_unchanged_assessment_is_retained(self):
        row, calls, initial, scopes = self.run_partial()
        self.assertEqual(scopes, [['C1', 'C2'], ['C2']])
        self.assertEqual(row['status'], 'ok')
        self.assertEqual(row['checks'][0]['assessment'], initial['C1'])
        self.assertEqual(row['supplements'][0]['rechecked_candidate_ids'], ['C2'])
        self.assertEqual(row['supplement_policy'], 'changed_candidate_view_v1')
        validate_model_boundary(row, LABELS, record=item())
        self.assertNotIn(item()['source'], json.dumps(calls))

    def test_partial_correction_and_forged_scope_or_final_checks(self):
        row, _, _, scopes = self.run_partial(repair=True)
        self.assertEqual(scopes, [['C1', 'C2'], ['C2'], ['C2']])
        self.assertEqual(row['status'], 'ok')
        for mutation in ('scope', 'check', 'policy', 'from_version'):
            bad = copy.deepcopy(row)
            if mutation == 'scope': bad['supplements'][0]['rechecked_candidate_ids'] = ['C1']
            if mutation == 'check': bad['checks'][1]['assessment']['reason'] = 'Forged'
            if mutation == 'policy': bad['supplement_policy'] = 'unknown_policy'
            if mutation == 'from_version': bad['supplements'][0]['from_version'] = 1
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                validate_model_boundary(bad, LABELS, record=item())

    def test_view_comparison_covers_shared_dependencies_types_and_deferred_context(self):
        from contract_evidence.evidence.runtime import evidence_supplement as s
        before = g.prepare_evidence(item(), LABELS)['packet']
        after = copy.deepcopy(before)
        self.assertEqual(s.recheck_candidate_ids(before, after, ['C1', 'C2']), [])
        # A shared compiler fact is visible even without candidate-specific additions.
        after['compiler'] = dict(status='unknown')
        self.assertEqual(s.recheck_candidate_ids(before, after, ['C1', 'C2']), ['C1', 'C2'])
        after = copy.deepcopy(before)
        after['candidates'][1]['deferred_evidence_ids'] = []
        self.assertEqual(s.recheck_candidate_ids(before, after, ['C1', 'C2']), ['C2'])
        # The type table is part of the candidate's view, not a request outcome.
        after = copy.deepcopy(before)
        symbol = next(s for s in after['symbol_types'] if s in select_packet(after, ['C2'])['symbol_types'])
        symbol['bits'] = 128
        self.assertIn('C2', s.recheck_candidate_ids(before, after, ['C1', 'C2']))




class ValidationCacheTests(unittest.TestCase):
    def cache(self):
        factory = getattr(supplements, 'EvidenceCache', None)
        self.assertIsNotNone(factory, 'Repeated source-bound audits need a contract-scoped content cache')
        return factory()

    def test_repeated_audit_reuses_successful_derivation_and_response_parsing(self):
        row, _, _, _ = SelectiveSupplementTests().run_partial()
        cache = self.cache()
        expected = validate_model_boundary(row, LABELS, record=item())
        self.assertEqual(validate_model_boundary(row, LABELS, record=item(), cache=cache), expected)
        with patch.object(g, 'prepare_evidence', wraps=g.prepare_evidence) as prepare, \
             patch.object(g, 'supplement_evidence', wraps=g.supplement_evidence) as provide, \
             patch.object(g, 'parse_checks', wraps=g.parse_checks) as parse:
            self.assertEqual(validate_model_boundary(copy.deepcopy(row), dict(LABELS), record=item(), cache=cache), expected)
            self.assertEqual((prepare.call_count, provide.call_count, parse.call_count), (0, 0, 0))

    def test_warm_cache_still_rejects_changed_provenance_and_published_results(self):
        row, _, _, _ = SelectiveSupplementTests().run_partial()
        cache = self.cache()
        validate_model_boundary(row, LABELS, record=item(), cache=cache)
        for mutation in ('source', 'labels', 'fact', 'response', 'request', 'grammar',
                         'check', 'outcome', 'scope', 'temperature'):
            bad = copy.deepcopy(row); source = item(); labels = dict(LABELS)
            if mutation == 'source': source['source'] = 'contract Different {}'
            if mutation == 'labels': labels['SWC-104'] = 'CHANGED LABEL MEANING'
            if mutation == 'fact': bad['evidence_versions'][1]['packet']['evidence'][0]['kind'] = 'forged'
            if mutation == 'response': bad['ledger'][-1]['response']['choices'][0]['message']['content'] = '{}'
            if mutation == 'request': bad['ledger'][0]['messages'][0]['content'] += 'forged'
            if mutation == 'grammar': bad['ledger'][0]['response_format'] = {}
            if mutation == 'check': bad['checks'][0]['assessment']['reason'] = 'forged'
            if mutation == 'outcome': bad['evidence_versions'][1]['outcomes'][0]['added_evidence_ids'] = []
            if mutation == 'scope': bad['supplements'][0]['rechecked_candidate_ids'] = ['C1']
            if mutation == 'temperature': bad['ledger'][0]['temperature'] = 0.7
            with self.subTest(mutation=mutation):
                with self.assertRaises((ValueError, KeyError)):
                    validate_model_boundary(bad, labels, record=source, cache=cache)
                self.assertEqual(validate_model_boundary(row, LABELS, record=item(), cache=cache),
                                 validate_model_boundary(row, LABELS, record=item()))

    def test_cache_returns_detached_values_and_does_not_remember_failure(self):
        cache = self.cache(); calls = []
        def compute():
            calls.append(1)
            if len(calls) == 1: raise ValueError('transient invalid input')
            return {'values': [7]}
        with self.assertRaises(ValueError): cache.run('proof', {'actual': 1}, compute)
        first = cache.run('proof', {'actual': 1}, compute); first['values'].append(99)
        self.assertEqual(cache.run('proof', {'actual': 1}, compute), {'values': [7]})
        self.assertEqual(len(calls), 2)

    def test_provider_reuses_unchanged_source_when_repeated_gap_adds_no_facts(self):
        value = item(); prepared = g.prepare_evidence(value, LABELS)
        candidate = next(c for c in prepared['packet']['candidates'] if c.get('deferred_evidence_ids'))
        gap = next(x for x in g.gap_options(prepared['packet'], candidate) if x['kind'] == 'state_binding')
        request = [dict(candidate_id=candidate['id'], **gap)]
        cache = self.cache()
        first = g.supplement_evidence(value, LABELS, prepared['packet'], prepared['audit']['id_maps'], request, cache=cache)
        self.assertEqual(first['outcomes'][0]['status'], 'added')
        with patch.object(g, 'extract', wraps=g.extract) as extract:
            second = g.supplement_evidence(value, LABELS, first['packet'], first['identity'], request, cache=cache)
            self.assertEqual(second['outcomes'][0]['status'], 'no_new_facts')
            self.assertEqual(second['packet'], first['packet'])
            self.assertEqual(extract.call_count, 0)
        forged = copy.deepcopy(first['identity']); forged['F']['F1'] = 'different-source-function'
        with self.assertRaises(ValueError):
            g.supplement_evidence(value, LABELS, first['packet'], forged, request, cache=cache)

    def test_cache_eviction_recomputes_without_reusing_other_inputs(self):
        cache = supplements.EvidenceCache(capacity=2); calls = []
        def compute(value):
            def result(): calls.append(value); return {'value': value}
            return result
        for value in [1, 2, 3, 1]:
            self.assertEqual(cache.run('value', value, compute(value)), {'value': value})
        self.assertEqual(calls, [1, 2, 3, 1])



if __name__ == '__main__': unittest.main()
