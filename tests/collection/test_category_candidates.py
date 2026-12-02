"""Source-only candidate membership and bounded evidence used by inspect."""
import copy
import unittest

from contract_evidence.collection.candidates import align_candidates
from tests.collection.test_candidate_discovery_randomness import compiler_record


class CategoryCandidateTests(unittest.TestCase):
    def model_pool(self, record, proposals):
        from contract_evidence.collection.neural_candidates import _inventory
        from contract_evidence.common.schema import digest
        aligned = align_candidates(record)
        groups = aligned['semantic_alignment']['groups']
        nodes = _inventory(aligned)[0][record['filename']]['nodes']
        entries = copy.deepcopy(groups)
        signals = []
        for ident, code, category in proposals:
            node = next(n for n in nodes if n['public']['code'] == code)
            signals.append(dict(id=ident, status='pending', context_only=False,
                                binding=node['binding'], proposal=dict(
                                    ast_node_id=node['public']['ast_node_id'], swc_id=category)))
            entries.append(dict(id=ident, categories=[], neural_hypotheses=[
                dict(signal_id=ident, swc_id=category)]))
        pool = dict(entries=entries, signals=signals, audit={'native_group_snapshot_sha256':digest(groups)})
        return aligned, pool

    def test_shortlist_requires_matching_operation_and_preserves_full_view(self):
        from contract_evidence.collection.category_candidates import build_category_candidates
        record = compiler_record('pragma solidity ^0.4.24; contract C {uint n;'
                                 'function f(uint x) public {require(n >= x); n -= x;}}',
                                 reports=[('SWC-116', 'require(n >= x)')])
        aligned, pool = self.model_pool(record, [('debit', 'n -= x', 'SWC-101'),
                                                ('comparison', 'n >= x', 'SWC-101'),
                                                ('noise', 'n >= x', 'SWC-107')])
        complete = build_category_candidates(aligned, pool)
        shortlist = {r['family']:r for r in build_category_candidates(aligned, pool, shortlist=True)}
        self.assertIn('reentrancy', {r['family'] for r in complete})
        self.assertEqual(set(shortlist), {'arithmetic', 'time_manipulation'})
        self.assertEqual(shortlist['arithmetic']['entry_ids'], ['debit'])
        site, = shortlist['arithmetic']['neural_sites']
        self.assertEqual(site['signal_id'], 'debit')
        self.assertEqual(record['source'][site['start']:site['end']], 'n -= x')
        self.assertEqual(site['quote'], 'n -= x')
        self.assertFalse(site['static_vote'])
        self.assertEqual(shortlist['time_manipulation']['report_ids'], ['PRIVATE_REPORT_CANARY_0'])
        pool['signals'][0]['binding'] = dict(pool['signals'][0]['binding'], start=0)
        self.assertEqual([r['family'] for r in build_category_candidates(aligned, pool, shortlist=True)],
                         ['time_manipulation'])

    def test_model_environment_and_structural_witnesses_match_the_proposed_site(self):
        from contract_evidence.collection.category_candidates import build_category_candidates
        cases = [
            ('struct Clock {uint timestamp;} Clock block; function f() public view returns(uint){return block.timestamp;}',
             'block.timestamp', 'SWC-116', False),
            ('function f() public view returns(uint){return block.timestamp;}', 'block.timestamp', 'SWC-116', True),
            ('function f(uint x) public view returns(uint,uint){return (block.number,x % 10);}',
             'block.number', 'SWC-120', False),
            ('function f() public view returns(uint){return block.number % 10;}', 'block.number', 'SWC-120', True),
            ('uint stored; function f(address a) public {a.call.value(stored)(); stored=0;}',
             'a.call.value(stored)()', 'SWC-107', True),
        ]
        for body, code, category, expected in cases:
            with self.subTest(code=code, body=body):
                record = compiler_record('pragma solidity ^0.4.24; contract C {' + body + '}')
                aligned, pool = self.model_pool(record, [('s', code, category)])
                rows = build_category_candidates(aligned, pool, shortlist=True)
                self.assertEqual(any(row['neural_sites'] for row in rows), expected)

    def test_model_low_level_call_must_be_the_proposed_operation(self):
        from contract_evidence.collection.category_candidates import build_category_candidates
        record = compiler_record('pragma solidity ^0.4.24; contract Q {uint public call;} '
            'contract C {function f(address dst, Q q) public {dst.transfer(q.call());}}')
        aligned, pool = self.model_pool(record, [('s', 'dst.transfer(q.call())', 'SWC-104')])
        self.assertFalse(any(r['neural_sites'] for r in build_category_candidates(aligned, pool, shortlist=True)))

    def test_inspect_keeps_four_direct_families_when_all_have_tool_support(self):
        source = ('pragma solidity ^0.4.24; contract C { function f(uint x) public pure '
                  'returns(uint) {return x + 1;}}')
        cats = ['SWC-101','SWC-104','SWC-106','SWC-116']
        record = compiler_record(source, reports=[(c, 'x + 1') for c in cats])
        families = [r['family'] for r in align_candidates(record, include_category_candidates=True)['category_candidates']]
        self.assertEqual(families, ['access_control', 'arithmetic', 'time_manipulation', 'unchecked_low_level_calls'])

    def test_only_original_affirmative_tool_reports_enter_first_pass(self):
        from tests.evidence.model.test_evidence_packet import record
        source = 'contract C { function f() public {} }'
        for change in ({'neural_signal':True}, {'status':'failed'}, {'polarity':'refute'}, {'snapshot_id':3},
                       {'status':'ok','tool_run_id':'missing'}):
            sample = record(source, [('SWC-107', 'function f() public {}')])
            sample['evidence'][0].update(change)
            with self.subTest(change=change):
                self.assertEqual(align_candidates(sample, include_category_candidates=True)['category_candidates'], [])
        sample = record(source, [('SWC-107', 'function f() public {}')])
        sample['evidence'][0]['source'] = sample['tool_runs'][0]['id']
        self.assertEqual(align_candidates(sample, include_category_candidates=True)['category_candidates'][0]['family'],
                         'reentrancy')
        sample['evidence'][0]['source'] = 'slither'
        sample['tool_runs'][0]['model_identity'] = {'run_id':'model'}
        self.assertEqual(align_candidates(sample, include_category_candidates=True)['category_candidates'], [])
        del sample['tool_runs']
        del sample['evidence'][0]['tool_run_id']
        self.assertEqual(align_candidates(sample, include_category_candidates=True)['category_candidates'][0]['family'],
                         'reentrancy')

    def inspect(self, source):
        record = compiler_record('pragma solidity ^0.4.24; contract Example {' + source + '}')
        aligned = align_candidates(record, include_category_candidates=True)
        result = aligned['category_candidates']
        for row in result:
            for site in row['source_sites']:
                self.assertEqual(record['source'][site['start']:site['end']], site['quote'])
                self.assertEqual(aligned['files'][record['filename']]['snapshot_id'], site['snapshot_id'])
        return {row['family']: row for row in result}

    def test_native_and_neural_members_are_retained_without_duplicating_a_family(self):
        from contract_evidence.collection import category_candidates
        pool = {'entries':[dict(id='n', categories=['SWC-113'], neural_hypotheses=[]),
                           dict(id='m', categories=[], neural_hypotheses=[dict(swc_id='SWC-128',signal_id='s')])]}
        from contract_evidence.common.schema import digest
        groups = [pool['entries'][0]]
        pool.update(signals=[], audit={'native_group_snapshot_sha256':digest(groups)})
        old = copy.deepcopy(pool)
        rows = category_candidates.build_category_candidates({'files':{},'semantic_alignment':{'groups':groups}}, pool)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['family'], 'denial_of_service')
        self.assertEqual(rows[0]['entry_ids'], ['m','n'])
        self.assertEqual(rows[0]['categories'], ['SWC-113','SWC-128'])
        self.assertEqual(pool, old)

    def test_external_write_to_modifier_authority_is_a_family_question(self):
        template = ('address key; modifier allowed() {require(msg.sender == key); _;} '
                    'function update(address value) public %s {key = value;}')
        self.assertIn('access_control', self.inspect(template % ''))
        self.assertNotIn('access_control', self.inspect(template % 'allowed'))

    def test_legacy_address_amount_ledger_and_checked_length(self):
        template = ('mapping(address=>uint) amounts; function move(address who,uint n) public {'
                    '%s amounts[msg.sender] -= n; amounts[who] += n;}')
        self.assertIn('short_addresses', self.inspect(template % ''))
        self.assertNotIn('short_addresses', self.inspect(template % 'require(msg.data.length >= 68);'))

    def test_public_hash_claim_and_sender_bound_claim(self):
        template = ('bytes32 constant target=bytes32(uint(9)); function claim(bytes32 value) public {'
                    'require(target == keccak256(%s)); msg.sender.transfer(1);}')
        self.assertIn('front_running', self.inspect(template % 'value'))
        self.assertNotIn('front_running', self.inspect(template % 'msg.sender,value'))

    def test_unrelated_clock_or_hash_does_not_add_entropy(self):
        self.assertNotIn('bad_randomness', self.inspect(
            'function height() public view returns(uint){return block.number;} '
            'function digest(bytes32 a) public pure returns(bytes32){return keccak256(a);}'))

    def test_constructor_array_initialization_is_not_runtime_cleanup(self):
        rows = self.inspect('uint[] values; constructor() public {values = new uint[](0);}')
        self.assertNotIn('denial_of_service', rows)

    def test_discarded_block_hash_is_not_an_entropy_use(self):
        rows = self.inspect('function observe(uint n) public view {block.blockhash(n);}')
        self.assertNotIn('bad_randomness', rows)

    def test_caller_authorized_hash_payment_is_not_a_public_claim(self):
        rows = self.inspect('address gate; bytes32 target; function claim(bytes32 v) public {'
                            'require(msg.sender==gate); require(target==keccak256(v)); msg.sender.transfer(1);}')
        self.assertNotIn('front_running', rows)

    def test_protected_allowance_overwrite_does_not_require_ordering_review(self):
        rows = self.inspect('mapping(address=>mapping(address=>uint)) quotas; '
            'function grant(address who,uint n) public {'
            'require(n==0 || quotas[msg.sender][who]==0); quotas[msg.sender][who]=n;}'
            'function debit(address who,uint n) public {quotas[who][msg.sender]-=n;}')
        self.assertNotIn('front_running', rows)

    def test_modifier_argument_shadowing_does_not_bind_state(self):
        rows = self.inspect('address key; modifier allowed(address key) {require(msg.sender==key); _;}'
                            'function update(address value) public {key=value;}')
        self.assertNotIn('access_control', rows)

    def test_reassigned_chain_input_and_discarded_hash_are_excluded(self):
        for statement in ('d=7; return keccak256(d);', 'keccak256(d); return 0;'):
            with self.subTest(statement=statement):
                rows = self.inspect('function h() public view returns(bytes32){'
                                    'uint d=block.difficulty;' + statement + '}')
                self.assertNotIn('bad_randomness', rows)

    def test_inspect_loads_matching_sealed_pool_and_rejects_a_stale_snapshot(self):
        import json
        import tempfile
        from pathlib import Path
        from hashlib import sha256
        from contract_evidence.collection import category_candidates
        from contract_evidence.common.schema import digest
        aligned = {'semantic_alignment':{'groups':[]},
                   'files':{'test.sol':{'snapshot_id':'snapshot'}}}
        pool = {'entries':[], 'signals':[{'binding':{'file':'test.sol','snapshot_id':'snapshot'}}],
                'audit':{'native_group_snapshot_sha256':digest([])}}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root/'pools'/'recovery'
            directory.mkdir(parents=True)
            content = json.dumps({'pool':pool,'validation':{'issues':[]}}).encode()
            (directory/'one.json').write_bytes(content)
            (root/'outputs-seal.json').write_text(json.dumps({'files':{'pools/recovery/one.json':sha256(content).hexdigest()}}))
            self.assertEqual(category_candidates.load_archived_pool(directory,'one',aligned), pool)
            aligned['files']['test.sol']['snapshot_id'] = 'new'
            with self.assertRaisesRegex(ValueError,'snapshot'):
                category_candidates.load_archived_pool(directory,'one',aligned)
            with self.assertRaises(ValueError):
                category_candidates.load_archived_pool(directory,'../one',aligned)

    def test_user_hash_named_sha3_is_not_a_native_preimage_check(self):
        rows = self.inspect('bytes32 target; function sha3(uint) internal pure returns(bytes32){return 0;}'
                            'function claim(uint v) public {require(target==sha3(v));msg.sender.transfer(1);}')
        self.assertNotIn('front_running', rows)
