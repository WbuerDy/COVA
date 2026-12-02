import copy
import unittest

from contract_evidence.common.schema import source_digest
from contract_evidence.evidence.model.runtime_citation_review import eligible, review_report
from tests.collection.test_semantic_alignment import compiled


def sample(body, operation, citation=None, version='0.8.33'):
    source = '\n'.join([
        'pragma solidity >=0.5.0;', 'contract Ledger {', ' uint balance;',
        ' function update(uint available, uint amount) public {', *body, ' }', '}',
    ])
    raw = compiled(source, version=version, id='example')
    snapshot = source_digest(source)

    def loc(line):
        return dict(file='F1', line=source.splitlines().index(line) + 1, quote=line)

    witness = dict(operation=loc(operation), consequence=loc(operation),
                   cause='The calculation adds a debit instead of subtracting it.',
                   effect='The operation stores an incorrect balance.',
                   comparison='The sign error is independent of overflow.')
    finding = dict(basis='corroborated_causal_witness', independent_witness=witness,
                   admissible_witnesses=[dict(origin='differential', witness=witness)],
                   targeted_assessment=dict(status='INSUFFICIENT', witness=None),
                   native_cluster_status='PENDING', citations=[])
    if citation:
        finding['citations'].append(dict(**loc(citation), snapshot=snapshot))
    record = dict(reason='differential_witness_without_location_corroboration', previous_finding=finding)
    report = dict(id='example', snapshots=[snapshot], retained=[], findings={},
                  pending=dict(arithmetic=record), unconfirmed=['arithmetic'])
    candidate = dict(id='example', categories=[dict(family='arithmetic', categories=['SWC-101'])])
    return raw, candidate, report


class RuntimeCitationReviewTests(unittest.TestCase):
    def test_only_attaches_independently_checkable_facts_to_the_existing_pending_record(self):
        add, sub = ' balance += amount;', ' balance = available - amount;'
        raw, candidate, report = sample([add, ' require(available >= amount);', ' unchecked {', sub, ' }'], add, sub)
        original = copy.deepcopy(report)
        updated = review_report(raw, candidate, report)
        self.assertEqual(original, report)
        self.assertEqual(review_report(raw, candidate, updated), updated)
        checks = updated['pending']['arithmetic'].pop('unsigned_arithmetic_checks')
        self.assertEqual(updated, original)
        self.assertEqual(checks['compilation_id'], raw['compiler_ast']['integrity_sha256'])
        self.assertEqual(checks['compiler_version'], [0, 8, 33])
        self.assertEqual([p['basis'] for p in checks['proofs']],
                         ['compiler_checked_unsigned_arithmetic', 'dominating_unsigned_subtraction_bound'])
        for p, line in zip(checks['proofs'], (add, sub)):
            span = p['source_byte_range']
            self.assertEqual(raw['source'].encode()[span['start']:span['start'] + span['length']].decode(),
                             line.strip().removesuffix(';'))

    def test_retained_sign_error_and_other_pending_reasons_are_unchanged(self):
        line = ' balance += amount;'
        raw, candidate, report = sample([line], line)
        record = report['pending'].pop('arithmetic')
        report.update(findings=dict(arithmetic=record['previous_finding']), retained=['arithmetic'], unconfirmed=[])
        self.assertFalse(eligible(report))
        self.assertEqual(review_report(raw, candidate, report), report)
        report.update(findings={}, retained=[], unconfirmed=['arithmetic'], pending=dict(arithmetic=record))
        record['reason'] = 'status_in_assertion'
        self.assertEqual(review_report(raw, candidate, report), report)

    def test_competing_witness_status_placeholder_or_distinct_consequence_is_skipped(self):
        line = ' balance += amount;'
        raw, candidate, report = sample([line], line)
        f = report['pending']['arithmetic']['previous_finding']
        w = f['independent_witness']
        f['admissible_witnesses'].append(dict(origin='native_scope', witness=w))
        self.assertEqual(review_report(raw, candidate, report), report)
        f['admissible_witnesses'].pop()
        w['effect'] = 'not_established'
        self.assertEqual(review_report(raw, candidate, report), report)
        w['effect'] = 'A different balance is stored.'
        w['consequence'] = dict(w['operation'], line=999)
        self.assertEqual(review_report(raw, candidate, report), report)

    def test_unguarded_old_compiler_wrong_operands_and_intervening_writes(self):
        op = ' balance = available - amount;'
        for body in ([' unchecked {', op, ' }'],
                     [' require(amount >= available);', ' unchecked {', op, ' }'],
                     [' require(available >= amount);', ' available = 0;', ' unchecked {', op, ' }'],
                     [' if (available >= amount) { balance = amount; }', ' unchecked {', op, ' }']):
            with self.subTest(body=body):
                raw, candidate, report = sample(body, op)
                self.assertEqual(review_report(raw, candidate, report), report)
        raw, candidate, report = sample([op], op, version='0.5.17')
        self.assertEqual(review_report(raw, candidate, report), report)

    def test_all_positions_must_bind_to_one_side_effect_free_assignment(self):
        primary = ' balance += amount;'
        for other in (' balance += amount; balance -= available;', ' balance += uint8(amount);'):
            with self.subTest(other=other):
                raw, candidate, report = sample([primary, other], primary, other)
                self.assertEqual(review_report(raw, candidate, report), report)
        assign = ' balance = amount;'
        raw, candidate, report = sample([primary, assign], primary, assign)
        updated = review_report(raw, candidate, report)
        self.assertEqual(updated['pending']['arithmetic']['unsigned_arithmetic_checks']['proofs'][1]['basis'],
                         'same_width_unsigned_copy')

    def test_wrong_snapshot_or_foreign_anchor_cannot_supply_proof(self):
        line = ' balance += amount;'
        raw, candidate, report = sample([line], line)
        raw['snapshot_id'] = 'different'
        self.assertEqual(review_report(raw, candidate, report), report)
        raw.pop('snapshot_id')
        w = report['pending']['arithmetic']['previous_finding']['independent_witness']
        for endpoint in ('operation', 'consequence'):
            w[endpoint]['ast_id'] = -1
        self.assertEqual(review_report(raw, candidate, report), report)
