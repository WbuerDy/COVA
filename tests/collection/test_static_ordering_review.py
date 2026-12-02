"""Compiler-backed opt-in ordering observations on neutral, synthetic programs."""
import unittest

from tests.support.solidity_review import compile_review_context


def rows(body, *, operations=None):
    from contract_evidence.collection.static_ordering_review import ordering_review_chains
    idx,ctx=compile_review_context('contract Desk {'+body+'}')
    sites=list(ordering_review_chains(idx,ctx,'example.sol',operations=operations))
    for p in sites:
        for q in [p,*p['related_evidence']]:
            a=ctx['nodes'][q['ast_id']]
            assert (q['file'],q['snapshot_id'],q['compilation_id'])==('example.sol',ctx['snapshot_id'],ctx['compilation_id'])
            assert q['quote']==idx['source'][a['start']:a['end']] and q['lines']==a['lines']
        assert p['family']==p['category']=='front_running' and p['static_vote'] is False
    return sites


BOOK='mapping(address=>mapping(address=>uint)) book;'
GIVE='function replace(address who,uint n) external {book[msg.sender][who]=n;}'
TAKE='function use(address who,uint n) external {book[who][msg.sender]-=n;}'
INIT='address chief; bool started; function setup(address next) external {require(!started); started=true; chief=next;}'
USE='uint counter; function configure() external {require(msg.sender==chief);counter+=1;}'


class StaticOrderingTests(unittest.TestCase):
    def test_matching_account_and_spender_on_a_resolved_storage_slot(self):
        s,=rows(BOOK+GIVE+TAKE)
        self.assertEqual(s['quote'],'book[msg.sender][who]=n')
        self.assertIn('book[who][msg.sender]-=n',[r['quote'] for r in s['related_evidence']])

    def test_allowance_guards_and_wrong_slots_do_not_qualify(self):
        for give,take in [(GIVE.replace('book[msg.sender][who]=n','require(book[msg.sender][who]==0 || n==0);book[msg.sender][who]=n'),TAKE),
                          (GIVE.replace('book[msg.sender][who]=n','book[msg.sender][who]+=n'),TAKE),
                          (GIVE,TAKE.replace('book[who][msg.sender]','book[msg.sender][who]')),
                          (GIVE,TAKE.replace('book[who]','other[who]')),
                          (GIVE.replace('=n;', '=n;require(n==0);'),TAKE)]:
            with self.subTest(give=give,take=take):
                self.assertFalse(rows(BOOK+BOOK.replace('book','other')+give+take))

    def test_public_one_time_initialization_of_effective_authority(self):
        s,=rows(INIT+USE)
        self.assertEqual(s['quote'],'chief=next')
        self.assertIn('require(msg.sender==chief)',[q['quote'] for q in s['related_evidence']])
        self.assertIn('started=true',[q['quote'] for q in s['related_evidence']])

    def test_caller_guards_unlocked_setter_and_unused_config_abstain(self):
        for src in [INIT.replace('require(!started);',''), INIT+USE.replace('msg.sender==chief','chief!=address(0)'),
                    INIT.replace('require(!started);','require(msg.sender==chief);require(!started);')+USE,
                    'modifier only() {_; require(msg.sender==chief); }'+INIT.replace('external {','external only {')+USE,
                    INIT.replace('started=true;','')+USE]:
            with self.subTest(src=src):
                self.assertFalse(rows(src))

    def test_resolved_single_use_modifier_and_caller_as_initial_value(self):
        src=('address chief;bool done;modifier once(){require(!done);done=true;_;}'
             'function initialize() external once {chief=msg.sender;}'+USE)
        s,=rows(src)
        self.assertEqual(s['quote'],'chief=msg.sender')
        self.assertTrue(s['related_evidence'])

    def test_passive_event_and_unrelated_balance_mutation_keep_resolved_debit(self):
        scheme=(BOOK+'mapping(address=>uint) balances; event Replaced(address a,address b,uint n);'
                +GIVE.replace('=n;', '=n; emit Replaced(msg.sender, who, n);')
                +TAKE.replace('book[who][msg.sender]-=n;', 'require(book[who][msg.sender]>=n);'
                              'balances[who]-=n;book[who][msg.sender]=book[who][msg.sender]-n;'))
        s,=rows(scheme)
        self.assertIn('book[who][msg.sender]=book[who][msg.sender]-n',[p['quote'] for p in s['related_evidence']])

    def test_first_use_zero_address_and_typed_configuration_target(self):
        zero='address chief; function initialize() external {require(chief==address(0));chief=msg.sender;}'
        s,=rows(zero+USE)
        self.assertEqual(s['quote'],'chief=msg.sender')
        config=('Peer unit; bool done; function init(Peer next) external {require(!done);done=true;unit=next;}'
                'function note(uint n) external {unit.record(n);}')
        s,=rows(config)
        self.assertEqual(s['quote'],'unit=next')
        self.assertIn('unit.record(n)',[q['quote'] for q in s['related_evidence']])

    def test_constructor_sets_latch_or_runs_initializer(self):
        closed=INIT.replace('external {','public {')+USE
        for ctor in ('constructor(){started=true;}','constructor(){setup(msg.sender);}'):
            self.assertFalse(rows(closed+ctor))

    def test_cross_file_supplied_index_is_rejected(self):
        from contract_evidence.collection.static_ordering_review import ordering_review_chains
        from contract_evidence.collection.universal_op_index import build_universal_op_index
        idx,ctx=compile_review_context('contract Desk {'+BOOK+GIVE+TAKE+'}')
        ops=build_universal_op_index(idx,ctx,'example.sol')
        self.assertEqual(len(list(ordering_review_chains(idx,ctx,'example.sol',operations=ops))),1)
        with self.assertRaises(ValueError):
            list(ordering_review_chains(idx,ctx,'different.sol',operations=ops))

    def test_selected_operation_inventory_never_invents_a_primary(self):
        self.assertFalse(rows(BOOK+GIVE+TAKE,operations=[]))
