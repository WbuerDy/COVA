"""Verified source relationships on compiled synthetic contracts."""
import unittest

from contract_evidence.collection.review_evidence import bound_site
from tests.support.solidity_review import compile_review_context


CONFIG = '''
interface Worker { function process(uint n) external; function probe() external view returns(uint); }
contract Desk {
    Worker private worker;
    Worker private spare;
    address private guardian;
    uint private value;
    function select(address who) external { require(who != address(0)); worker=Worker(who); }
    function change(address who) external { guardian=who; }
    function use(uint input) external { worker.process(input); }
    function guarded(uint input) external { require(msg.sender==guardian); value=input; }
}
'''
LOCAL = '''
contract Gate {
    address private authority;
    address private unrelated;
    uint private tally;
    function permits(address person) internal view returns(bool) { return person == authority; }
    function act(uint value) external { if(!permits(msg.sender)) revert(); tally=value; }
}
'''
ROLE = '''
interface Policy {
    function hasRole(bytes32 role,address subject) external view returns(bool);
    function grantRole(bytes32 role,address subject) external;
    function revokeRole(bytes32 role,address subject) external;
}
contract Client {
    Policy private policy;
    mapping(address=>uint) private record;
    function act(address person) external {
        require(policy.hasRole({subject:person,role:bytes32(0)}));
        delete record[person];
    }
}
'''


def inspect(body):
    from contract_evidence.collection.authority_dependencies import authority_dependency_sites
    index, ctx = compile_review_context(body)
    rows = list(authority_dependency_sites(index, ctx))
    for row in rows:
        assert row['family'] == 'access_control' and isinstance(row['rank'], int)
        anchors = [row['anchor'], *(a for _, a in row['related'])]
        assert len(anchors) > 1 and len({a['ast_id'] for a in anchors}) == len(anchors)
        for a in anchors:
            assert bound_site(a, ctx, 'example.sol', index['source'])['quote'] == a['text']
    return [(r['rule'], r['anchor']['text'], {k:a['text'] for k,a in r['related']}) for r in rows]


class AuthorityDependencyTests(unittest.TestCase):
    def test_external_input_reaches_persisted_call_target_or_caller_guard(self):
        rows = inspect(CONFIG)
        self.assertEqual({(r,op) for r,op,_ in rows}, {
            ('entry_configures_typed_call_target','worker=Worker(who)'),
            ('entry_configures_caller_authority','guardian=who')})
        dispatch = next(links for _,op,links in rows if op.startswith('worker'))
        self.assertEqual(dispatch['configured_call'], 'worker.process(input)')
        identity = next(links for _,op,links in rows if op.startswith('guardian'))
        self.assertEqual(identity['caller_condition'], 'msg.sender==guardian')
        self.assertEqual(identity['guarded_effect'], 'value=input')

    def test_contract_formal_and_address_to_typed_receiver(self):
        code = CONFIG.replace('select(address who)', 'select(Worker who)').replace(
            'require(who != address(0)); worker=Worker(who);','worker=who;')
        self.assertIn('worker=who', [op for _,op,_ in inspect(code)])
        code = CONFIG.replace('Worker private worker;', 'address private worker;').replace(
            'worker=Worker(who);','worker=who;').replace('worker.process(input)', 'Worker(worker).process(input)')
        self.assertIn('worker=who', [op for _,op,_ in inspect(code)])

    def test_excludes_read_only_same_entry_different_state_and_constructor(self):
        for old,new in [
            ('worker.process(input);','worker.probe();'),
            ('worker.process(input);','spare.process(input);'),
            ('worker.process(input);','Worker worker=spare; worker.process(input);'),
            ('function select(address who) external','constructor(address who)'),
            ('worker=Worker(who);','who=address(0); worker=Worker(who);'),
            ('worker=Worker(who);','worker=Worker(who); delete worker;'),
            ('worker.process(input);','worker=spare; worker.process(input);'),
            ('worker.process(input);',''),
        ]:
            with self.subTest(new=new):
                self.assertNotIn('entry_configures_typed_call_target', [r for r,_,_ in inspect(CONFIG.replace(old,new))])
        guardless = CONFIG.replace('value=input;', 'input;')
        self.assertNotIn('entry_configures_caller_authority', [r for r,_,_ in inspect(guardless)])

    def test_single_entry_and_sibling_contracts_cannot_be_joined(self):
        one = CONFIG.replace('worker.process(input);','').replace('worker=Worker(who);','worker=Worker(who); worker.process(1);')
        self.assertNotIn('entry_configures_typed_call_target', [r for r,_,_ in inspect(one)])
        self.assertFalse(inspect('''
          interface W { function go() external; }
          contract Base { W internal target; }
          contract A is Base { function put(W x) external { target=x; } }
          contract B is Base { function run() external { target.go(); } }
        '''))

    def test_persisted_configuration_across_returned_call_and_guard_modifier(self):
        code = CONFIG.replace('function process(uint n) external;', 'function process(uint n) external returns(uint);')
        code = code.replace('external { worker.process(input); }', 'external returns(uint) { return worker.process(input); }')
        code = code.replace('function guarded(uint input) external { require(msg.sender==guardian);',
                            'modifier gate() { require(msg.sender==guardian); _; } function guarded(uint input) external gate {')
        rows = inspect(code)
        self.assertEqual({r for r,_,_ in rows}, {'entry_configures_typed_call_target', 'entry_configures_caller_authority'})
        row = next(links for r,_,links in rows if r=='entry_configures_caller_authority')
        self.assertEqual(row['modifier_application'], 'gate')
        self.assertEqual(row['caller_condition'], 'msg.sender==guardian')

    def test_config_rolled_back_or_replaced_and_mismatched_context(self):
        for suffix in ('revert();', 'reset();'):
            code = CONFIG.replace('worker=Worker(who);', 'worker=Worker(who); ' + suffix).replace(
                'function change', 'function reset() private { delete worker; } function change')
            self.assertNotIn('entry_configures_typed_call_target', [r for r,_,_ in inspect(code)])
        from contract_evidence.collection.authority_dependencies import authority_dependency_sites
        index, ctx = compile_review_context(CONFIG)
        self.assertEqual(list(authority_dependency_sites(index, None)), [])
        self.assertEqual(list(authority_dependency_sites(dict(index, source=' ' + index['source']), ctx)), [])

    def test_local_query_checks_a_specific_caller_against_exact_identity(self):
        row, = inspect(LOCAL)
        self.assertEqual(row[:2], ('resolved_authority_query_guards_effect', 'permits(msg.sender)'))
        self.assertEqual(row[2]['checked_subject'], 'msg.sender')
        self.assertEqual(row[2]['identity_comparison'], 'person == authority')
        self.assertEqual(row[2]['guarded_effect'], 'tally=value')

    def test_ordinary_boolean_query_inverted_policy_and_dispatched_helper_abstain(self):
        for old,new in [
            ('person == authority','person != address(0)'),
            ('person == authority','authority == unrelated'),
            ('if(!permits(msg.sender))','if(permits(msg.sender))'),
            ('internal view returns','internal view virtual returns'),
            ('tally=value;','value;'),
            ('if(!permits(msg.sender)) revert();','if(value > 0) {require(permits(msg.sender));}'),
        ]:
            with self.subTest(new=new):
                self.assertFalse(inspect(LOCAL.replace(old,new)))

    def test_role_surface_and_exact_address_operand_under_guard(self):
        row, = inspect(ROLE)
        self.assertEqual(row[0], 'resolved_authority_query_guards_effect')
        self.assertEqual(row[2]['checked_subject'], 'person')
        self.assertEqual(row[2]['guarded_effect'], 'delete record[person]')
        for old,new in [('function grantRole', 'function notify'), ('require(policy.hasRole','require(!policy.hasRole'),
                        ('delete record[person]', 'record[person]')]:
            with self.subTest(new=new):
                self.assertFalse(inspect(ROLE.replace(old,new)))
