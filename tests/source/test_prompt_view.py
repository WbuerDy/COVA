import copy
import hashlib
import importlib.util
import json
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.source.context import build_shared_context, select_context


MAIN = '''import "./Base.sol";
import "./Math.sol";
contract Vault is Base {
 modifier outer() { require(msg.sender == owner); _; require(!locked); }
 modifier inner() { require(!locked); locked = true; _; locked = false; }
 function pay(address to, uint amount) public outer inner {
  uint n = Math.checked(Math.double(amount));
  if (amount > 0) require(credit > amount);
  credit -= amount;
  to.call(abi.encode(n));
 }
 function refill(uint value) public { credit += value; }
}
'''
BASE = '''contract Base {
 address owner;
 bool locked;
 uint credit;
 function setLock(bool value) public { locked = value; }
}
'''
LIBRARY = '''library Math {
 /// @custom:precondition caller ensures amount does not overflow
 function double(uint amount) internal pure returns (uint) { return amount * 2; }
 /// @custom:precondition caller ensures recipient authorization
 function checked(uint amount) internal pure returns (uint) {
  require(amount < 100); return amount;
 }
}
'''
FILES = {'Vault.sol': MAIN, 'Base.sol': BASE, 'Math.sol': LIBRARY}


def fixture():
    snapshot = hashlib.sha256(MAIN.encode()).hexdigest()
    aligned = align_candidates(dict(
        source=MAIN, filename='Vault.sol', dependencies={'Base.sol': BASE, 'Math.sol': LIBRARY},
        evidence=[dict(id='risk', source='tool', category='SWC-107', snapshot_id=snapshot,
                       function='pay', quotes=['to.call(abi.encode(n))'],
                       claim='Call before a possible later state update')]))
    context = build_shared_context(aligned)
    return aligned, context, select_context(context, [aligned['candidates'][0]['id']])


def effective(view, collection, row, field):
    """Read the public defaults convention, not a production compression helper."""
    if field in row:
        return row[field]
    rules = view.get('defaults', {}).get(collection, {})
    return rules.get('by_kind', {}).get(row.get('kind'), {}).get(field,
               rules.get('all', {}).get(field))


def reference_text(view, reference, parent_code=None, parent_file=None):
    code_id = reference.get('code_id', parent_code)
    code = next((row for row in view['code'] if row['id'] == code_id), None)
    filename = reference.get('file', code['file'] if code else parent_file)
    return FILES[filename][reference['start']:reference['end']]


class PromptViewTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.source.prompt_view'),
                             'The compact model prompt view must be implemented')
        from contract_evidence.source.prompt_view import compact_context, compact_risks
        self.compact, self.compact_risks = compact_context, compact_risks

    def test_complete_code_offsets_and_line_ranges_survive_with_one_snapshot_per_file(self):
        _, _, selected = fixture()
        result = self.compact(selected)
        self.assertEqual({row['id'] for row in result['code']}, {row['id'] for row in selected['code']})
        for code in result['code']:
            source = FILES[code['file']]
            self.assertEqual(code['text'], source[code['start']:code['end']])
            self.assertEqual(code['line_range'], [source[:code['start']].count('\n') + 1,
                                                  source[:max(code['start'], code['end'] - 1)].count('\n') + 1])
        self.assertEqual(result['source_snapshots'], {
            name: hashlib.sha256(source.encode()).hexdigest() for name, source in FILES.items()})
        serialized = json.dumps(result)
        for snapshot in result['source_snapshots'].values():
            self.assertEqual(serialized.count(snapshot), 1)

    def test_modifier_order_postlude_and_conditional_guard_scope_are_preserved(self):
        _, _, selected = fixture()
        result = self.compact(selected)
        applications = sorted((g for g in result['guards'] if g['kind'] == 'modifier_application'),
                              key=lambda g: g['application_order'])
        self.assertEqual([g['name'] for g in applications], ['outer', 'inner'])
        self.assertEqual(applications[0]['continuation_guard_id'], applications[1]['id'])
        pay = next(code for code in result['code'] if code.get('name') == 'pay')
        self.assertEqual(applications[1]['continuation_code_id'], pay['id'])
        outer = applications[0]['alternatives'][0]
        self.assertEqual(outer['placeholder_offsets'], [MAIN.index('_;', MAIN.index('modifier outer'))])
        self.assertEqual([part['phase'] for part in outer['segments']], ['before_placeholder', 'after_placeholder'])
        self.assertIn('require(!locked)', reference_text(result, outer['segments'][1]['source_ref'], outer['code_id']))
        self.assertEqual(effective(result, 'guards', applications[0], 'applicability'), 'not_proven')
        self.assertIn('not proven', effective(result, 'guards.alternatives', outer, 'continuation_status'))
        scoped = next(g for g in result['guards'] if g['kind'] == 'require' and
                      any('credit > amount' in reference_text(result, ref, g['code_id']) for ref in g['source_refs']))
        self.assertTrue(scoped['scope']['control_path'])
        self.assertEqual(scoped['candidate_relations'][0]['source_order'], 'before')
        self.assertEqual(scoped['candidate_relations'][0]['scope_relation'], 'different_branch_or_scope')
        original = next(g for g in selected['guards'] if g['id'] == scoped['id'])
        self.assertEqual(scoped['scope']['block_path'], original['scope']['block_path'])
        self.assertEqual(scoped['scope']['control_path'], original['scope']['control_path'])
        self.assertEqual(scoped['candidate_relations'], original['candidate_relations'])

    def test_library_assumptions_checks_effect_conditions_and_expansions_stay_distinct(self):
        _, _, selected = fixture()
        result = self.compact(selected)
        summaries = {s['name']: s for s in result['summaries']}
        self.assertEqual(set(summaries), {'checked', 'double'})
        self.assertEqual(summaries['double']['checks'], [])
        self.assertTrue(summaries['checked']['checks'])
        for summary in summaries.values():
            for premise in summary['preconditions']:
                self.assertEqual(effective(result, 'summaries.preconditions', premise, 'status'), 'assumption_not_verified')
                text = reference_text(result, premise['source_refs'][0], summary['code_id'], summary['file'])
                self.assertIn('@custom:precondition caller ensures', text)
            for effect in summary['conditional_effects']:
                self.assertEqual(effective(result, 'summaries.conditional_effects', effect, 'condition'),
                                 'Only if execution reaches this return normally.')
            self.assertTrue(effective(result, 'summaries', summary, 'unknowns'))
        gap = next(m for m in result['missing'] if m['kind'] == 'library_implementation')
        self.assertEqual(gap['resolvable_code_ids'], [summaries['double']['code_id']])
        self.assertNotIn(summaries['double']['code_id'], {c['id'] for c in result['code']})
        self.assertEqual({m['id'] for m in result['missing']}, {m['id'] for m in selected['missing']})
        self.assertEqual(result['bindings'], selected['bindings'])

    def test_reader_writer_references_are_kept_once_and_extra_aggregate_refs_survive(self):
        _, _, selected = fixture()
        original = next(r for r in selected['state_relations'] if r.get('state', {}).get('name') == 'credit')
        extra = dict(original['source_refs'][0], start=1, end=2)
        original['source_refs'].append(extra)
        result = self.compact(selected)
        relation = next(r for r in result['state_relations'] if r['id'] == original['id'])
        names = {c['id']: c.get('name') for c in result['code']}
        self.assertEqual({names[r['code_id']] for r in relation['readers']}, {'pay', 'refill'})
        self.assertEqual({names[r['code_id']] for r in relation['writers']}, {'pay', 'refill'})
        self.assertEqual(relation['state']['file'], 'Base.sol')
        for group in ('readers', 'writers'):
            for usage in relation[group]:
                self.assertTrue(usage['source_refs'])
                for ref in usage['source_refs']:
                    self.assertIn('credit', reference_text(result, ref, usage['code_id']))
        self.assertEqual([(r['start'], r['end']) for r in relation['source_refs']], [(1, 2)])
        self.assertIn('Storage aliases', effective(result, 'state_relations', relation, 'unknowns')[0])

    def test_identical_dependency_text_keeps_file_and_canonical_id_distinctions(self):
        library = 'contract Base { modifier gate() { require(msg.sender != address(0)); _; } }'
        main = 'import "./A.sol"; import "./B.sol"; contract C is Base { function f(address a) public gate { a.call(""); } }'
        snapshot = hashlib.sha256(main.encode()).hexdigest()
        aligned = align_candidates(dict(source=main, filename='Main.sol', dependencies={'A.sol': library, 'B.sol': library},
            evidence=[dict(id='r', source='tool', category='SWC-107', snapshot_id=snapshot, quotes=['a.call("")'])]))
        selected = select_context(build_shared_context(aligned), [aligned['candidates'][0]['id']])
        result = self.compact(selected)
        gates = [c for c in result['code'] if c.get('name') == 'gate']
        self.assertEqual({c['file'] for c in gates}, {'A.sol', 'B.sol'})
        self.assertEqual(len({c['id'] for c in gates}), 2)
        self.assertEqual(result['source_snapshots']['A.sol'], result['source_snapshots']['B.sol'])
        self.assertTrue(any(gap['kind'] == 'ambiguous_modifier' for gap in result['missing']))

    def test_compaction_is_pure_and_substantially_reduces_a_constructed_context(self):
        _, _, selected = fixture()
        before = copy.deepcopy(selected)
        result = self.compact(selected)
        size = lambda value: len(json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode())
        self.assertLess(size(result), size(selected) * .70)
        self.assertEqual(selected, before)
        for name in ('code', 'guards', 'summaries', 'state_relations', 'missing'):
            self.assertEqual([row['id'] for row in result[name]], [row['id'] for row in selected[name]])
        result['code'][0]['text'] = 'changed'
        self.assertEqual(selected, before)

    def test_risk_claims_quotes_diagnostics_and_uncertain_locations_are_not_summarized(self):
        aligned, _, _ = fixture()
        risks = copy.deepcopy(aligned['risk_evidence'])
        risks.append(dict(risks[0], id='unlocated', location_status='unlocated', anchor_ids=[],
                          source_pointers=[], diagnostics=['A required dependency was unavailable.']))
        risks[0]['source_pointers'].append(copy.deepcopy(risks[0]['source_pointers'][0]))
        original = copy.deepcopy(risks)
        result = self.compact_risks(risks)
        self.assertEqual([row['id'] for row in result], ['risk', 'unlocated'])
        self.assertEqual(result[0]['claim'], 'Call before a possible later state update')
        self.assertEqual(result[0]['source_pointers'][0]['quote'], 'to.call(abi.encode(n))')
        self.assertEqual(len(result[0]['source_pointers']), 1)
        self.assertEqual(result[1]['location_status'], 'unlocated')
        self.assertEqual(result[1]['diagnostics'], ['A required dependency was unavailable.'])
        self.assertEqual(risks, original)
        self.assertNotIn('snapshot_id', json.dumps(result))

    def test_conflicting_snapshots_are_not_silently_combined(self):
        _, _, selected = fixture()
        selected['guards'][0]['source_refs'][0]['snapshot_id'] = 'conflicting-snapshot'
        with self.assertRaises(ValueError):
            self.compact(selected)


if __name__ == '__main__':
    unittest.main()
