"""Local syntax omissions cannot be inferred from a different function's count."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
import unittest

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.evidence.protocol import evidence_reasoning as reasoning
from contract_evidence.evidence.model.evidence_focus import focus_packet, reveal_context
from contract_evidence.evidence.model.evidence_groups import compact_packet, expand_packet, select_packet
from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.evidence.runtime.evidence_supplement import supplement_evidence
from tests.evidence.model.test_evidence_packet import record, LABELS
from tests.evidence.runtime.test_evidence_supplement import library_record
from tests.compiler.test_builtin_expression_projection import compiler_packet, reported_call


SOURCE = ('contract C {uint x; function a(address t) public {t.call(""); x=0;}'
          'function b() public {x=1; uint y=2+3;}}')


def control_ids(packet, candidate=None):
    return {o['evidence_id'] for o in reasoning.gap_options(packet, candidate or packet['candidates'][0])
            if o['kind'] == 'control_flow'}


class LocalGapProvenanceTests(unittest.TestCase):
    def test_two_state_requests_may_discover_helpers_in_either_order(self):
        from contract_evidence.evidence.runtime.evidence_supplement import validate_versions
        from contract_evidence.common.schema import digest
        source=('contract C {uint x;uint y;'
            'function helperX(address t) internal{t.call("");}'
            'function helperY(address t) internal{t.send(1);}'
            'function setX(address t) public{x=1;helperX(t);}'
            'function setY(address t) public{y=1;helperY(t);}'
            'function pay(address u) public{u.call("");x=0;y=0;}}')
        value=record(source,[('SWC-104','t.call('),('SWC-104','t.send('),('SWC-107','u.call(')])
        prepared=grounded.prepare_evidence(value,LABELS);packet=prepared['packet']
        candidate=next(c for c in packet['candidates'] if c['category']=='SWC-107')
        relations=[f['id'] for f in packet['evidence'] if f['kind']=='state_relation']
        self.assertEqual(len(relations),2)
        for order in (relations,relations[::-1]):
            requests=[dict(candidate_id=candidate['id'],kind='state_binding',evidence_id=key) for key in order]
            addition=grounded.supplement_evidence(value,LABELS,packet,prepared['audit']['id_maps'],requests)
            expanded=addition['packet']
            enriched=next(c for c in expanded['candidates'] if c['id']==candidate['id'])
            self.assertEqual(len(enriched['operation_inventory'])-len(candidate['operation_inventory']),2)
            row=dict(protocol_version=7,evidence_packet=packet,final_evidence_packet=expanded,
                evidence_versions=[dict(packet=packet,packet_sha256=digest(packet)),
                    dict(packet=expanded,packet_sha256=digest(expanded),requests=requests,outcomes=addition['outcomes'])])
            with self.subTest(order=order):
                self.assertEqual(validate_versions(row,LABELS,record=value),[packet,expanded])
                self.assertEqual(validate_versions(row,LABELS),[packet,expanded])

    def test_supplement_closure_extends_inventory_for_newly_permitted_helper(self):
        from contract_evidence.evidence.runtime.evidence_supplement import validate_versions
        from contract_evidence.common.schema import digest
        source = ('contract C {uint x; function helper(address t) internal {t.call("");}'
                  'function set(address t) public{x=1;helper(t);}'
                  'function pay(address u) public {u.call("");x=0;}}')
        value = record(source, [('SWC-104', 't.call('), ('SWC-107', 'u.call(')])
        prepared = grounded.prepare_evidence(value, LABELS); p = prepared['packet']
        before = copy.deepcopy(p)
        candidate = next(c for c in p['candidates'] if c['category'] == 'SWC-107')
        relation = next(f for f in p['evidence'] if f['kind'] == 'state_relation')
        request = dict(candidate_id=candidate['id'], kind='state_binding', evidence_id=relation['id'])
        addition = grounded.supplement_evidence(value, LABELS, p, prepared['audit']['id_maps'], [request])
        expanded = addition['packet']; validate_packet(expanded)
        updated = next(c for c in expanded['candidates'] if c['id'] == candidate['id'])
        added_functions = {k for k in updated['evidence_ids'] if k.startswith('F')} - set(candidate['evidence_ids'])
        self.assertEqual(len(added_functions), 1)
        old_inventory = {r['function_id']: r for r in candidate['operation_inventory']}
        new_inventory = {r['function_id']: r for r in updated['operation_inventory']}
        known = {r['function_id']: r for c in p['candidates'] for r in c['operation_inventory']}
        self.assertEqual({k: new_inventory[k] for k in old_inventory}, old_inventory)
        self.assertEqual({k: new_inventory[k] for k in added_functions}, {k: known[k] for k in added_functions})
        self.assertEqual(p, before)
        self.assertEqual([c for c in expanded['candidates'] if c['id'] != candidate['id']],
                         [c for c in p['candidates'] if c['id'] != candidate['id']])
        # The next supplement overlays the enriched candidate onto a fresh
        # source baseline; its newly granted helper inventory must survive.
        again = grounded.supplement_evidence(value, LABELS, expanded, addition['identity'], [request])
        self.assertEqual(again['packet'], expanded)
        self.assertEqual(again['outcomes'][0]['status'], 'no_new_facts')
        row = dict(protocol_version=7, evidence_packet=p, final_evidence_packet=expanded,
                   evidence_versions=[dict(packet=p, packet_sha256=digest(p)),
                       dict(packet=expanded, packet_sha256=digest(expanded), requests=[request], outcomes=addition['outcomes'])])
        self.assertEqual(validate_versions(row, LABELS, record=value), [p, expanded])
        self.assertEqual(validate_versions(row, LABELS), [p, expanded])
        for function in list(old_inventory)[:1] + sorted(added_functions):
            bad = copy.deepcopy(row)
            changed = next(c for c in bad['final_evidence_packet']['candidates'] if c['id'] == candidate['id'])
            next(r for r in changed['operation_inventory'] if r['function_id'] == function)['indexed_operation_count'] += 1
            bad['evidence_versions'][1]['packet_sha256'] = digest(bad['final_evidence_packet'])
            with self.subTest(function=function), self.assertRaises(ValueError):
                validate_versions(bad, LABELS)

    def test_routing_inventory_stays_in_audit_not_model_evidence(self):
        prepared = grounded.prepare_evidence(record(SOURCE, [('SWC-104', 't.call(')]), LABELS)
        packet = prepared['packet']; before = copy.deepcopy(packet)
        self.assertIn('operation_inventory', packet['candidates'][0])
        messages = grounded.render(packet, LABELS, grounded.instruction(packet))
        envelope = json.loads(messages[1]['content'])
        self.assertNotIn('operation_inventory', envelope['evidence']['candidates'][0])
        self.assertEqual(packet, before)
        self.assertEqual(envelope['reasoning_cards'][0]['decisive_gap_options'],
                         grounded.gap_options(packet, packet['candidates'][0]))

    def test_unrelated_omissions_do_not_warrant_complete_function_requests(self):
        p = prepare_evidence(record(SOURCE, [('SWC-104', 't.call(')]), LABELS)['packet']
        call = reported_call(p)
        sibling = next(f for f in p['evidence'] if f.get('operation') == 'state_write'
                       and f['function_id'] != call['function_id'])
        self.assertGreater(p['coverage']['omitted_context_operation_count'], 0)
        self.assertNotIn(call['id'], control_ids(p))
        self.assertIn(sibling['id'], control_ids(p))

    def test_inventory_survives_focus_group_compaction_and_reveal(self):
        p = prepare_evidence(record(SOURCE, [('SWC-104', 't.call('), ('SWC-107', 't.call(')]), LABELS)['packet']
        inventory = p['candidates'][0]['operation_inventory']
        focused = focus_packet(p)
        selected = select_packet(expand_packet(compact_packet(focused)), ['C1'])
        self.assertEqual(selected['candidates'][0]['operation_inventory'], inventory)
        self.assertTrue(selected['candidates'][0]['deferred_evidence_ids'])
        self.assertTrue(any(o['kind'] == 'candidate_context'
                            for o in grounded.gap_options(selected, selected['candidates'][0])))
        revealed, added = reveal_context(selected, p, 'C1')
        self.assertTrue(added)
        self.assertEqual(revealed['candidates'][0]['operation_inventory'], inventory)
        self.assertEqual(control_ids(revealed), control_ids(p))
        self.assertNotIn(reported_call(revealed)['id'], control_ids(revealed))

    def test_library_omission_is_requestable_and_recomputed_after_supplement(self):
        value = library_record(2)
        prepared = prepare_evidence(value, LABELS); p = prepared['packet']
        summary = next(f for f in p['evidence'] if f['kind'] == 'library_summary')
        guard = next(f for f in p['evidence'] if f.get('guard_kind') == 'require'
                     and f['function_id'] == summary['function_id'])
        self.assertIn(guard['id'], control_ids(p))
        request = dict(candidate_id='C1', kind='control_flow', evidence_id=guard['id'])
        enriched = supplement_evidence(value, LABELS, p, prepared['audit']['id_maps'], [request])['packet']
        self.assertNotIn(guard['id'], control_ids(enriched))
        self.assertIn(guard['id'], control_ids(enriched, enriched['candidates'][1]))
        self.assertEqual(enriched['candidates'][0]['operation_inventory'], p['candidates'][0]['operation_inventory'])
        self.assertEqual(enriched['candidates'][1], p['candidates'][1])

    def test_unsupported_local_branch_remains_requestable_without_contaminating_other_function(self):
        p = prepare_evidence(record(SOURCE, [('SWC-104', 't.call(')]), LABELS)['packet']
        call = reported_call(p)
        # Source-independent protocol fixture: an explicit unresolved branch is
        # still decisive even when the indexed operation inventory is complete.
        p['evidence'].append(dict(id='M999', kind='missing_fact', missing_kind='unresolved_control_flow',
                                 related_ids=[call['function_id']], candidate_ids=['C1']))
        p['candidates'][0]['evidence_ids'].append('M999')
        validate_packet(p)
        self.assertIn(call['id'], control_ids(p))
        self.assertIn(dict(kind='dependency_source', evidence_id='M999'), reasoning.gap_options(p, p['candidates'][0]))

    def test_modifier_continuation_preserves_actual_unsupported_control(self):
        source = ('contract C {modifier first(){_;} modifier second(){assembly {mstore(0,1)} _;}'
                  'function a(address t) public first second {t.call("");}}')
        value = record(source, [('SWC-104', 't.call(')])
        prepared = prepare_evidence(value, LABELS); p = prepared['packet']
        guards = [f for f in p['evidence'] if f.get('guard_kind') == 'modifier_application']
        self.assertEqual(p['coverage']['omitted_context_operation_count'], 0)
        self.assertTrue(any(f.get('missing_kind') == 'unresolved_control_flow' for f in p['evidence']))
        self.assertTrue(all(f['id'] in control_ids(p) for f in guards))
        self.assertNotIn(reported_call(p)['id'], control_ids(p))
        request = dict(candidate_id='C1', kind='control_flow', evidence_id=guards[0]['id'])
        expanded = reasoning.supplement_evidence(value, LABELS, p, prepared['audit']['id_maps'], [request])
        self.assertEqual(expanded['outcomes'][0]['status'], 'no_new_facts')
        self.assertIn(guards[0]['id'], control_ids(expanded['packet']))

    def test_grounded_provider_updates_local_gaps_through_focus_and_supplement(self):
        value = library_record()
        prepared = grounded.prepare_evidence(value, LABELS); p = prepared['packet']
        summary = next(f for f in p['evidence'] if f['kind'] == 'library_summary')
        guard = next(f for f in p['evidence'] if f.get('guard_kind') == 'require'
                     and f['function_id'] == summary['function_id'])
        request = dict(candidate_id='C1', kind='control_flow', evidence_id=guard['id'])
        self.assertIn({k: request[k] for k in ('kind', 'evidence_id')}, grounded.gap_options(p, p['candidates'][0]))
        expanded = grounded.supplement_evidence(value, LABELS, p, prepared['audit']['id_maps'], [request])
        self.assertEqual(expanded['outcomes'][0]['status'], 'added')
        self.assertNotIn(guard['id'], control_ids(expanded['packet']))
        self.assertEqual(expanded['packet']['candidates'][0]['operation_inventory'], p['candidates'][0]['operation_inventory'])

    def test_old_packets_without_inventory_keep_conservative_gap_behavior(self):
        p = prepare_evidence(record(SOURCE, [('SWC-104', 't.call(')]), LABELS)['packet']
        p['candidates'][0].pop('operation_inventory', None)
        validate_packet(p)
        self.assertIn(reported_call(p)['id'], control_ids(p))

    def test_inventory_rejects_foreign_duplicate_incomplete_and_untyped_counts(self):
        p = prepare_evidence(record(SOURCE, [('SWC-104', 't.call(')]), LABELS)['packet']
        original = p['candidates'][0]['operation_inventory']
        for inventory in ([dict(function_id='F999', indexed_operation_count=1)],
                          [dict(function_id=['F1'], indexed_operation_count=1)],
                          original + [original[0]], original[1:],
                          [dict(r, indexed_operation_count=True) for r in original],
                          [dict(r, indexed_operation_count=-1) for r in original],
                          [dict(r, indexed_operation_count=0) for r in original]):
            with self.subTest(inventory=inventory), self.assertRaises(ValueError):
                bad = copy.deepcopy(p); bad['candidates'][0]['operation_inventory'] = inventory
                validate_packet(bad)


class BuiltinDependencyConsistencyTests(unittest.TestCase):
    def test_compact_sha3_builtin_does_not_create_unknown_user_dependency(self):
        p = compiler_packet('contract C{function f(address a)public{a.call(sha3("go()"));}}')
        self.assertEqual(reported_call(p)['expression']['arguments'][0]['callee'],
                         dict(kind='builtin', role='keccak256'))
        self.assertFalse(any(f.get('missing_kind') == 'unresolved_call' for f in p['evidence']))
        self.assertFalse(any(f.get('kind') == 'call_relation' and f.get('resolution') == 'unresolved'
                             for f in p['evidence']))

    def test_ambiguous_legacy_positive_reference_remains_unknown(self):
        p = compiler_packet('contract C{function f(address a)public{a.call(sha3("go()"));}}', legacy=True)
        self.assertEqual(reported_call(p)['expression']['arguments'][0]['callee']['kind'], 'symbol')
        self.assertTrue(any(f.get('missing_kind') == 'unresolved_call' for f in p['evidence']))


FROZEN = PROJECT_ROOT / 'experiment_results/smartbugs143-ordering-repair-14b96k-20261103'


@unittest.skipUnless((FROZEN / 'inputs/SmartBugs-curated/records.json').exists(), 'Frozen audit fixture unavailable')
class FrozenGapRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((FROZEN / 'inputs/SmartBugs-curated/records.json').read_text())
        cls.labels = json.loads((FROZEN / 'inputs/SmartBugs-curated/labels.json').read_text())

    def test_actual_complete_c030_calls_no_longer_advertise_control_flow(self):
        p = grounded.prepare_evidence(self.records[29], self.labels)['packet']
        for cid, oid in [('C2', 'O41'), ('C4', 'O47')]:
            c = next(c for c in p['candidates'] if c['id'] == cid)
            self.assertIn(oid, c['evidence_ids'])
            self.assertNotIn(dict(kind='control_flow', evidence_id=oid), grounded.gap_options(p, c))

    def test_c021_actual_batch_supplement_closure_preserves_inventory_and_replays(self):
        from contract_evidence.evidence.runtime.evidence_supplement import validate_versions
        from contract_evidence.common.schema import digest
        value = self.records[20]
        prepared = grounded.prepare_evidence(value, self.labels); packet = prepared['packet']
        historical = json.loads((FROZEN / 'runs/SmartBugs-curated/evidence_only/000020.json').read_text())
        old_maps = historical['evidence_audit']['id_maps']; new_maps = prepared['audit']['id_maps']
        def current(namespace, old_id):
            return next(key for key, native in new_maps[namespace].items()
                        if native == old_maps[namespace][old_id])
        reentry, caller = current('C', 'C5'), current('C', 'C6')
        owner, balance = current('D', 'D1'), current('D', 'D4')
        requests = [dict(candidate_id=reentry, kind='state_binding', evidence_id=key) for key in (owner, balance)]
        # The complete legacy sha3 identity removes the old phantom M1.
        # Evidence IDs may shift; source-bound native identities must not.
        self.assertNotIn(old_maps['M']['M1'], new_maps.get('M', {}).values())
        # Owner authorization precedes the assumed executed call; it cannot
        # decide the failure continuation. Retain this rejection independently
        # of the two legitimate reentry state expansions in the same batch.
        with self.assertRaisesRegex(ValueError, 'invalid_missing_requests'):
            grounded.supplement_evidence(value, self.labels, packet, new_maps,
                requests + [dict(candidate_id=caller, kind='state_binding', evidence_id=owner)])
        addition = grounded.supplement_evidence(value, self.labels, packet, prepared['audit']['id_maps'], requests)
        expanded = addition['packet']; validate_packet(expanded)
        candidate = next(c for c in expanded['candidates'] if c['id'] == reentry)
        function = current('F', 'F3')
        self.assertIn(function, candidate['evidence_ids'])
        self.assertIn(dict(function_id=function, indexed_operation_count=3), candidate['operation_inventory'])
        for before, after in zip(packet['candidates'], expanded['candidates']):
            if before['id'] != reentry:self.assertEqual(before, after)
        row = dict(protocol_version=7, evidence_packet=packet, final_evidence_packet=expanded,
                   evidence_versions=[dict(packet=packet, packet_sha256=digest(packet)),
                       dict(packet=expanded, packet_sha256=digest(expanded), requests=requests, outcomes=addition['outcomes'])])
        self.assertEqual(validate_versions(row, self.labels, record=value), [packet, expanded])

    def test_cross_entry_scope_and_coexisting_candidates_keep_their_permissions(self):
        from contract_evidence.verification.core.evidence_grounding import bindings
        for number in (48, 79, 49):
            old = json.loads((FROZEN / f'runs/SmartBugs-curated/evidence_only/{number-1:06}.json').read_text())['evidence_packet']
            p = grounded.prepare_evidence(self.records[number-1], self.labels)['packet']
            self.assertEqual([(c['id'], c['category']) for c in p['candidates']],
                             [(c['id'], c['category']) for c in old['candidates']])
            old_candidates = {c['id']: c for c in old['candidates']}
            for c in p['candidates']:
                self.assertEqual(bindings(p, c), bindings(old, old_candidates[c['id']]))
            if number == 49:
                self.assertLessEqual({'SWC-104', 'SWC-107'}, {c['category'] for c in p['candidates']})
                def supported_branches(packet):
                    schema = grounded.response_format(packet, self.labels)['json_schema']['schema']
                    return {cid: [s for s in spec['anyOf']
                                  if s['properties']['verdict']['enum'] == ['supported']]
                            for cid, spec in schema['properties']['checks']['properties'].items()}
                self.assertEqual(supported_branches(p), supported_branches(old))


if __name__ == '__main__':
    unittest.main()
