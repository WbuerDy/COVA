import unittest

from contract_evidence.common.schema import source_digest
from contract_evidence.evidence.model.time_use_review import review_report
from tests.collection.test_no_effect_declaration_review import compiled


def sample(lines, op, extra=''):
    text = 'pragma solidity 0.8.12;\ncontract Clock {\n' + '\n'.join(lines) + '\n' + extra + '\n}'
    raw = dict(compiled(text), id='clock')
    location = dict(file='F1', line=text.splitlines().index(op)+1, quote=op)
    snapshot = source_digest(text)
    m = dict(sources=[dict(file='F1', offset=0, compiler='0.8.12', snapshot=snapshot,
            lines={str(i):v for i,v in enumerate(text.splitlines(),1) if v.strip()})])
    witness = dict(operation=location, consequence=location, native=[])
    f = dict(basis='corroborated_causal_witness', citations=[dict(location,snapshot=snapshot)],
             admissible_witnesses=[dict(origin='full_source_supplement',witness=witness)])
    r = dict(id='clock', retained=['time_manipulation'], findings=dict(time_manipulation=f), snapshots=[snapshot],
             pending={}, unconfirmed=[])
    return raw,m,r


class TimeUseTests(unittest.TestCase):
    def test_isolated_view_has_only_a_returned_boolean_and_external_use_remains_unknown(self):
        line = '  return block.timestamp >= 1200;'
        raw,m,r = sample([' function read() external view returns (bool) {',line,' }'], line)
        revised = review_report(raw,m,r)
        self.assertEqual(revised['unconfirmed'], ['time_manipulation'])
        note = revised['pending']['time_manipulation']
        self.assertEqual(note['previous_finding'], r['findings']['time_manipulation'])
        self.assertEqual(note['source_fact']['kind'], 'isolated_read_only_time_comparison')
        self.assertEqual(revised, review_report(raw,m,revised))
        self.assertEqual(r['retained'], ['time_manipulation'])

    def test_time_upper_bound_parameter_is_documented_without_claiming_a_fixed_boundary(self):
        line = '  require(block.timestamp <= limit);'
        raw,m,r = sample([' function run(uint limit) external {',line,'  outcome = 3;',' }'],line,' uint outcome;')
        revised = review_report(raw,m,r)
        self.assertEqual(revised['retained'], r['retained'])
        self.assertEqual(revised['time_use_notes'][0]['kind'], 'caller_supplied_time_limit')
        self.assertEqual(revised, review_report(raw,m,revised))

    def test_mathematical_tautology_and_unrelated_native_evidence(self):
        line = '  require(block.timestamp >= 0);'
        raw,m,r = sample([' function run() external {',line,'  outcome = 3;',' }'],line,' uint outcome;')
        self.assertEqual(review_report(raw,m,r)['retained'], [])
        r['findings']['time_manipulation']['admissible_witnesses'].append(dict(origin='native_scope',witness={}))
        self.assertEqual(review_report(raw,m,r),r)

    def test_foreign_material_or_different_witness_location_is_ineligible(self):
        line = '  require(block.timestamp == block.timestamp);'
        raw,m,r = sample([' function run() external {',line,' }'], line)
        old_source = raw['source']
        raw['source'] = old_source + '\n'
        self.assertEqual(review_report(raw,m,r),r)
        raw['source'] = old_source
        evidence = r['findings']['time_manipulation']['admissible_witnesses'][0]['witness']
        evidence['consequence'] = dict(file='F1',line=2,quote='contract Clock {')
        self.assertEqual(review_report(raw,m,r),r)

    def test_other_reachable_effects_foreign_citations_and_variable_limit_remain_open(self):
        line = '  return block.timestamp >= 1200;'
        raw,m,r = sample([' function read() public view returns (bool) {',line,' }'],line,
                         'uint amount; function update() external { if (read()) amount = 3; }')
        self.assertEqual(review_report(raw,m,r), r)
        guard = '  require(block.timestamp <= limit);'
        raw,m,r = sample([' function run(uint limit) external {','  limit += 4;',guard,' }'],guard)
        self.assertEqual(review_report(raw,m,r), r)
        raw,m,r = sample([' function read() external view returns(bool) {',line,' }'],line)
        r['findings']['time_manipulation']['citations'][0]['snapshot'] = 'foreign'
        self.assertEqual(review_report(raw,m,r),r)

    def test_time_limit_in_signature_digest_is_different_from_an_unsigned_argument(self):
        line = '  require(block.timestamp <= limit);'
        base = [' function run(uint limit, uint other, uint8 v, bytes32 r, bytes32 s) external {',
                '  bytes32 h = keccak256(abi.encode(limit, other));',
                '  address signer = ecrecover(h, v, r, s);', '  require(signer != address(0));',
                '  require(other == counts[signer]++);',line,' }']
        for signed in (True, False):
            body = list(base)
            if not signed: body[1] = '  bytes32 h = keccak256(abi.encode(other, other));'
            raw,m,r = sample(body,line,'mapping(address=>uint) counts;')
            fact, = review_report(raw,m,r)['time_use_notes']
            self.assertEqual('signature_digest' in fact, signed)
