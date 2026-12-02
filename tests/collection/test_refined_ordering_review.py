"""Synthetic compiler-bound examples of the three opt-in ordering structures."""
import unittest

from tests.support.solidity_review import compile_review_context


def proposals(source):
    from contract_evidence.collection.refined_ordering_review import refined_ordering_sites
    idx, ctx = compile_review_context(source)
    rows = list(refined_ordering_sites(idx, ctx, 'example.sol'))
    for row in rows:
        assert row['family'] == row['category'] == 'front_running'
        assert row['admission_eligible'] and row['static_vote'] is False
        for p in (row, *row['related_evidence']):
            span = ctx['nodes'][p['ast_id']]
            assert (p['snapshot_id'],p['compilation_id'],p['file']) == (ctx['snapshot_id'],ctx['compilation_id'],'example.sol')
            assert p['quote'] == idx['source'][span['start']:span['end']]
    return rows


APPROVE = '''contract A { mapping(address=>mapping(address=>uint)) limits;
    function approve(address spender,uint amount) public returns(bool) {
        limits[msg.sender][spender]=amount; return true; } }'''
INIT = '''contract A { bool done; address manager; uint total;
    function initializeVault(address next) external {require(!done);done=true;manager=next;}
    function use() external {require(msg.sender==manager);total++;} }'''
MINT = '''interface Token {function totalSupply() external view returns(uint);
    function balanceOf(address) external view returns(uint); function mint(address,uint256) external;}
    contract A {Token token;uint rate;function move(uint n) external {rate=n;}
    function settle(uint n,uint limit,bytes32 expected) external {uint out=rate*n;token.mint(msg.sender,out);} }'''


class RefinedOrderingTests(unittest.TestCase):
    def test_direct_standard_approval_retains_both_storage_keys(self):
        for src in (APPROVE, APPROVE.replace('limits[msg.sender]', 'require(spender!=address(0));limits[msg.sender]')):
            result, = proposals(src)
            self.assertEqual(result['quote'],'limits[msg.sender][spender]=amount')
            self.assertEqual(result['rule'],'refined_allowance_overwrite')

    def test_protected_or_nonstandard_assignment_is_not_an_approval(self):
        for src in (APPROVE.replace('=amount;', '+=amount;'), APPROVE.replace('=amount;', '=0;'),
                    APPROVE.replace('approve(', 'replace('), APPROVE.replace('[msg.sender][spender]','[spender][msg.sender]'),
                    APPROVE.replace('limits[msg.sender]', 'require(amount==0 || limits[msg.sender][spender]==0);limits[msg.sender]')):
            self.assertFalse(proposals(src))

    def test_prefixed_initializer_closes_latch_and_configures_later_caller(self):
        for name in ('initPool','initializeVault','setupRouter','setUp_Stage'):
            result, = proposals(INIT.replace('initializeVault',name))
            self.assertEqual(result['quote'],'manager=next')
            self.assertEqual(result['rule'],'refined_one_time_configuration')
            self.assertIn('done=true', [p['quote'] for p in result['related_evidence']])

    def test_prefix_without_a_one_time_consumed_effect_or_with_authority_abstains(self):
        for src in (INIT.replace('initializeVault','initialBalance'),INIT.replace('done=true;', ''),
                    INIT.replace('manager=next;', ''), INIT.replace('require(msg.sender==manager);',''),
                    INIT.replace('require(!done);','require(msg.sender==manager);require(!done);'),
                    INIT.replace('function use()', 'constructor() {done=true;} function use()'),
                    INIT.replace('function use()', 'function reset() external {done=false;} function use()')):
            self.assertFalse(proposals(src))

    def test_first_setup_grants_role_verified_by_another_abi_entry(self):
        src = INIT.replace('address manager;', 'mapping(address=>bool) managers;').replace(
            'manager=next;', 'managers[next]=true;').replace('msg.sender==manager', 'managers[msg.sender]')
        row, = proposals(src)
        self.assertEqual(row['quote'],'managers[next]=true')
        self.assertTrue(any('managers[msg.sender]' in p['quote'] for p in row['related_evidence']))
        self.assertFalse(proposals(src.replace('managers[msg.sender]', 'managers[address(0)]')))

    def test_configuration_storage_supplies_an_actual_payout(self):
        src = INIT.replace('address manager;', 'uint rate;').replace('address next', 'uint next').replace(
            'manager=next;', 'rate=next;').replace('require(msg.sender==manager);total++;',
                                                   'payable(msg.sender).transfer(rate);')
        row, = proposals(src)
        self.assertEqual(row['quote'], 'rate=next')
        self.assertFalse(proposals(src.replace('transfer(rate)', 'transfer(total)')))

    def test_public_configuration_without_a_gate_is_not_called_first_use(self):
        src = INIT.replace('require(!done);done=true;', '')
        row, = proposals(src)
        self.assertEqual(row['rule'], 'refined_public_configuration')
        self.assertFalse(any('gate' in p['role'] for p in row['related_evidence']))
        self.assertFalse(proposals(src.replace('manager=next;', 'require(msg.sender==manager);manager=next;')))
        self.assertFalse(proposals(src.replace('manager=next;', 'total=1;')))

    def test_shared_value_decides_minted_amount_with_real_competing_writer(self):
        result, = proposals(MINT)
        self.assertEqual(result['quote'],'token.mint(msg.sender,out)')
        self.assertEqual(result['rule'],'refined_shared_mint_settlement')
        self.assertIn('rate=n',[p['quote'] for p in result['related_evidence']])
        for src in (MINT.replace('msg.sender,out', 'msg.sender,n'),
                    MINT.replace('rate=n;', ''), MINT.replace('mint(', 'announce('),
                    MINT.replace('function balanceOf(address) external view returns(uint);', '')):
            self.assertFalse(proposals(src))

    def test_mint_leaves_genuine_deadline_slippage_and_commitment_protected(self):
        for guard in ('require(block.timestamp<=limit);','require(out>=limit);',
                      'require(keccak256(abi.encode(rate))==expected);'):
            self.assertFalse(proposals(MINT.replace('token.mint(', guard+'token.mint(')))
        self.assertEqual(len(proposals(MINT.replace('token.mint(', 'require(n>=limit);token.mint('))),1)

    def test_context_binding(self):
        from contract_evidence.collection.refined_ordering_review import refined_ordering_sites
        idx,ctx=compile_review_context(APPROVE)
        with self.assertRaises(ValueError):
            list(refined_ordering_sites(idx,dict(ctx,snapshot_id='invalid'),'example.sol'))
