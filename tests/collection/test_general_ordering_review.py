"""Source-bound review questions for shared settlement in synthetic programs."""
import unittest
import json
import subprocess
from hashlib import sha256

from tests.support.paths import PROJECT_ROOT
from tests.support.solidity_review import compile_review_context


def sites(body):
    from contract_evidence.collection.general_ordering_review import general_ordering_sites
    index, ctx = compile_review_context('contract Sample {' + body + '}')
    result = list(general_ordering_sites(index, ctx, 'example.sol'))
    for site in result:
        assert site['family'] == site['category'] == 'front_running'
        assert site['static_vote'] is False and site['concrete']
        for point in (site, *site['related_evidence']):
            node = ctx['nodes'][point['ast_id']]
            assert point['snapshot_id'] == index['snapshot_id']
            assert point['compilation_id'] == ctx['compilation_id']
            assert point['quote'] == index['source'][node['start']:node['end']]
    return result


BASE = 'uint rate; function change(uint n) external {rate=n;}'
ARGS = 'uint units,uint floor,uint until,bytes32 expected'
CALC = 'uint value=units*rate; uint quoted=value;'
PAY = 'payable(msg.sender).transfer(quoted);'


def program(statements, base=BASE):
    return base + 'function settle(' + ARGS + ') external {' + statements + '}'


class GeneralOrderingTests(unittest.TestCase):
    def test_equivalent_old_compact_abi_entry_and_constructor_exclusion(self):
        from contract_evidence.collection.general_ordering_review import general_ordering_sites
        from contract_evidence.source.alignment_scopes import verified_ast_context
        from contract_evidence.source.source_index import build_program_index

        for version in ('0.4.24', '0.4.26', '0.5.16', '0.8.28'):
            addr = 'address' if version.startswith('0.4.') else 'address payable'
            public = 'function change(uint n) public'
            cases = [(public, '', 1), ('constructor(uint n) public', '', 0),
                     (public, 'require(bound>0);', 1), (public, 'require(block.timestamp<=bound);', 0),
                     (public, 'if(shared<bound) revert();', 0),
                     (public, 'if(bound==0) revert();', 1),
                     ('function revert() private pure {} ' + public, 'if(shared<bound) revert();', 1)]
            for setter, guard, expected in cases:
                with self.subTest(version=version, setter=setter, guard=guard):
                    src = (f'pragma solidity {version}; contract Sample {{ uint shared; {setter} {{shared=n;}} '
                           f'function settle({addr} recipient,uint bound) public {{ {guard} recipient.transfer(shared); }} }}')
                    standard = {'language':'Solidity','sources':{'example.sol':{'content':src}},
                                'settings':{'outputSelection':{'*':{'':['ast']}}}}
                    compiler = PROJECT_ROOT / '.local-runtime/solcx' / ('solc-v' + version)
                    out = json.loads(subprocess.run([str(compiler), '--standard-json'], check=True, timeout=10,
                                     capture_output=True, text=True, input=json.dumps(standard)).stdout)
                    self.assertFalse([e for e in out.get('errors', []) if e['severity']=='error'])
                    snap = sha256(src.encode()).hexdigest()
                    artifact = {'ast':out['sources']['example.sol']['ast'], 'provenance':{
                        'snapshot_id':snap, 'input_source':{'sha256':snap}, 'compiler':{'version':version},
                        'execution':{'returncode':0,'external_timeout':False}}}
                    index=build_program_index(src,snap,artifact)
                    self.assertEqual(len(list(general_ordering_sites(index,verified_ast_context(index),'example.sol'))), expected)

    def test_block_and_parameter_guard_scope_equivalence(self):
        for prefix in ('', 'unchecked'):
            with self.subTest(prefix=prefix):
                self.assertEqual(len(sites(program(CALC + prefix + '{' + PAY + '}'))), 1)
                self.assertFalse(sites(program(CALC + prefix + '{require(quoted>=floor);}' + PAY)))
                self.assertFalse(sites(program(CALC + prefix + '{return;}' + PAY)))

    def test_conditional_quantity_has_distinct_feasible_outcomes(self):
        for amount, expected in [('rate>floor?units:1', 1), ('rate>floor?units:units', 0),
                                 ('false?rate:units', 0), ('rate*0', 0)]:
            with self.subTest(amount=amount):
                self.assertEqual(len(sites(program('payable(msg.sender).transfer(' + amount + ');'))), expected)
        self.assertFalse(sites(program('uint q=rate>floor?units:1;require(q>=floor);payable(msg.sender).transfer(q);')))

    def test_guarded_persistent_allocation_with_pure_computed_value(self):
        base = BASE + 'mapping(address=>uint) balances;'
        allocation = 'balances[msg.sender]=units+1;'
        for stmts in ('if(rate>floor){' + allocation + '}', 'require(rate>floor);' + allocation,
                      'if(rate<=floor) revert();' + allocation,
                      'balances[msg.sender]=rate>floor ? units+1 : 0;',
                      'uint q=rate>floor ? units+1 : 0; balances[msg.sender]=q;'):
            with self.subTest(stmts=stmts):
                self.assertEqual(len(sites(program(stmts,base))),1)
        self.assertFalse(sites(program('require(rate>=units);rate-=units;balances[msg.sender]=units+1;',base)))
        self.assertFalse(sites(program('balances[msg.sender]=rate>floor ? units+1 : units+1;',base)))
        arms = 'if(rate>floor){balances[msg.sender]=units+1;}else{balances[msg.sender]=units;}'
        self.assertEqual(len(sites(program(arms,base))),2)
        self.assertFalse(sites(program(arms.replace('=units+1;', '=units;'),base)))

    def test_subtraction_keeps_operand_order(self):
        self.assertEqual(len(sites(program('rate=units-rate;'))),1)
        self.assertFalse(sites(program('rate=rate-units;')))

    def test_reaches_the_actual_payment_through_two_local_definitions(self):
        site, = sites(program(CALC + PAY))
        self.assertEqual(site['quote'], PAY[:-1])
        points = {p['role']: p for p in site['related_evidence']}
        self.assertEqual(points['competing_state_write']['quote'], 'rate=n')
        self.assertIn('rate', points['shared_state_read']['quote'])

    def test_branch_and_noncommuting_overwrite(self):
        site, = sites(program('if(rate>units){payable(msg.sender).transfer(units);}'))
        self.assertIn('rate>units', [p['quote'] for p in site['related_evidence']])
        self.assertEqual([p['quote'] for p in sites(program('rate=rate/units;'))],
                         ['rate=rate/units'])
        self.assertFalse(sites(program('rate=rate+units;')))

    def test_branch_controls_separate_persistent_allocation(self):
        base = BASE + 'mapping(address=>uint) allocation; bool active;'
        for effect in ('allocation[msg.sender]=units', 'active=true'):
            found, = sites(program('if(rate>floor){' + effect + ';}', base))
            self.assertEqual(found['quote'], effect)
        self.assertFalse(sites(program('if(rate>floor){allocation[msg.sender]+=1;}',base)))
        self.assertFalse(sites(program('if(rate>floor){active=true;}else{active=true;}',base)))
        self.assertFalse(sites(program('if(units>floor){active=true;}',base)))

    def test_constant_result_and_reverting_entry_do_not_supply_dependency(self):
        self.assertFalse(sites(program('if(rate>=rate){payable(msg.sender).transfer(units);}')))
        self.assertFalse(sites(program('payable(msg.sender).transfer(rate-rate);')))
        self.assertFalse(sites(program(CALC + PAY,BASE.replace('rate=n;', 'rate=n; revert();'))))

    def test_balance_debit_needs_matching_solvency_condition(self):
        pay='payable(msg.sender).transfer(units);'
        self.assertFalse(sites(program('require(rate>=units);'+pay+'rate-=units;')))
        self.assertTrue(sites(program('require(rate>floor);rate-=units;'+pay)))

    def test_dominating_real_guards(self):
        for guard in ('require(block.timestamp<=until);', 'require(quoted>=floor);',
                      'if(value<floor) revert();',
                      'require(keccak256(abi.encode(rate))==expected);'):
            with self.subTest(guard=guard):
                self.assertFalse(sites(program(CALC + guard + PAY)))

    def test_guards_need_same_result_state_direction_and_dominance(self):
        for guard in ('require(units>=floor);', 'require(quoted<=floor);',
                      'require(block.timestamp>=until);', 'require(block.timestamp<=until+block.timestamp);',
                      'require(keccak256(abi.encode(units))==expected);',
                      'if(units==0){require(quoted>=floor);}',
                      'require(quoted>=floor || units>0);'):
            with self.subTest(guard=guard):
                self.assertEqual(len(sites(program(CALC + guard + PAY))), 1)

    def test_independent_storage_keys_and_caller_balance(self):
        base = 'mapping(uint=>uint) table; function change(uint n) external {table[2]=n;}'
        self.assertEqual(len(sites(program('payable(msg.sender).transfer(table[2]);',base))),1)
        self.assertFalse(sites(program('payable(msg.sender).transfer(table[1]);',base)))
        base = 'mapping(address=>uint) table; function change(uint n) external {table[msg.sender]=n;}'
        self.assertFalse(sites(program('payable(msg.sender).transfer(table[msg.sender]);',base)))

    def test_used_value_not_cooccurrence_or_solvency_check(self):
        self.assertFalse(sites(program(CALC + 'quoted=units;' + PAY)))
        self.assertFalse(sites(program('require(rate>=units);rate-=units;payable(msg.sender).transfer(units);')))
        self.assertFalse(sites(program('uint rate=units;payable(msg.sender).transfer(rate);')))
        self.assertFalse(sites(program(CALC + PAY, 'uint rate; address owner; function change(uint n) external {require(msg.sender==owner);rate=n;}')))

    def test_state_commitment_names_the_still_consumed_version(self):
        guard='require(keccak256(abi.encode(rate))==expected);'
        self.assertTrue(sites(program(CALC + 'rate=units;' + guard + PAY)))
        self.assertFalse(sites(program('rate=units;' + CALC + PAY)))

    def test_irrelevant_boundary_cannot_hide_branch_control(self):
        self.assertTrue(sites(program('require(units>=units);if(rate>0){payable(msg.sender).transfer(units);}')))

    def test_distinct_arms_change_settlement_and_identical_ones_do_not(self):
        action = 'payable(msg.sender).transfer(units);'
        code = 'if(rate>floor){' + action + '}else{' + action + '}'
        self.assertFalse(sites(program(code)))
        self.assertEqual(len(sites(program(code.replace('transfer(units);}', 'transfer(1);}', 1)))), 2)

    def test_limited_writer_scope_and_caller_selected_address(self):
        writer = 'uint rate; address owner;function change(uint n) external {if(msg.sender==owner){rate=n;}}'
        self.assertFalse(sites(program(CALC + PAY, writer)))
        self.assertTrue(sites(program(CALC + PAY, BASE.replace('uint n)', 'uint n,address self)').replace('rate=n;', 'require(msg.sender==self);rate=n;'))))

    def test_previous_caller_commitment_anchors_the_exact_outcome(self):
        base = BASE + 'mapping(address=>bytes32) dig; function remember(bytes32 h) external {dig[msg.sender]=h;}'
        gate = 'require(keccak256(abi.encode(quoted))==dig[msg.sender]);'
        self.assertFalse(sites(program(CALC + gate + PAY, base)))
        self.assertTrue(sites(program(CALC + gate.replace('encode(quoted)', 'encode(units)') + PAY, base)))
        self.assertTrue(sites(program(CALC + 'dig[msg.sender]=expected;' + gate + PAY, base)))

    def test_invalid_context_rejected_and_ordinary_control_path_untouched(self):
        from contract_evidence.collection.general_ordering_review import general_ordering_sites
        index,ctx=compile_review_context('contract Unit {}')
        with self.assertRaises(ValueError):
            list(general_ordering_sites(index,dict(ctx,snapshot_id='different'),'example.sol'))

    def test_missing_writer_coordinate_abstains_only_for_that_function(self):
        from contract_evidence.collection.general_ordering_review import general_ordering_sites
        from contract_evidence.source.alignment_scopes import verified_ast_context
        source = ('contract Sample {uint a; uint b; '
                  'function first(uint n) external {a=n;} function second(uint n) external {b=n;} '
                  'function left() external {payable(msg.sender).transfer(a);} '
                  'function right() external {payable(msg.sender).transfer(b);} }')
        index, ctx = compile_review_context(source)
        missing = next(n['id'] for n in ctx['nodes'].values() if n['kind'] == 'Assignment'
                       and index['source'][n['start']:n['end']] == 'a=n')
        index['ast_nodes'] = [n for n in index['ast_nodes'] if n['id'] != missing]
        rows = general_ordering_sites(index, verified_ast_context(index), 'example.sol')
        self.assertEqual([p['quote'] for p in rows], ['payable(msg.sender).transfer(b)'])
