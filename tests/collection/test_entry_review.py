"""Only nominate visible operations and the specific boundary they depend on."""
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.source.alignment_scopes import verified_ast_context
from tests.collection.test_semantic_alignment import compiled


def inspect(source):
    from contract_evidence.collection.entry_review import entry_sites
    aligned = align_candidates(compiled('pragma solidity 0.8.28; ' + source, version='0.8.28'))
    file, = aligned['files'].values()
    index = file['index']
    out = entry_sites(index, verified_ast_context(index))
    return [(s['rule'], s['anchor']['text'], {k: a['text'] for k,a in s['related']}) for s in out]


class EntryReviewTests(unittest.TestCase):
    def test_shared_writer_and_declared_guard_quoted_separately(self):
        src = """contract Settings { address owner; uint cap;
        modifier onlyOwner(){require(msg.sender == owner); _;}
        function configure(uint n) external onlyOwner {cap = n;}
        function reset(uint n) external {cap = n + 1;}
        }"""
        sites = inspect(src)
        self.assertIn(('shared_write_with_different_entry_guard', 'cap = n + 1',
                       {'other_entry_write':'cap = n', 'authority_modifier':'onlyOwner'}), sites)
        self.assertEqual(inspect(src.replace('require(msg.sender == owner);', '')), [])
        emitted = src.replace('address owner;', 'address owner; event Read();').replace(
            'require(msg.sender == owner);', 'emit Read();')
        self.assertEqual(inspect(emitted), [])

    def test_pause_marker_binds_action_and_guard(self):
        src = """contract Settings { bool paused; uint cap;
        modifier whenNotPaused(){require(!paused); _;}
        function configure(uint n) external whenNotPaused {cap = n;}
        }"""
        self.assertIn(('declared_availability_gate_on_effect', 'cap = n',
                       {'availability_modifier':'whenNotPaused'}), inspect(src))
        self.assertEqual(inspect(src.replace('cap = n;', 'uint temporary = n;')), [])

    def test_mandatory_service_call_and_state_update_only_on_same_path(self):
        src = """interface Service { function update(uint n) external; }
        contract Meter { Service service; uint total;
        function sync(uint amount) external {total += amount; service.update(amount);}
        }"""
        self.assertIn(('state_commit_and_mandatory_external_call', 'service.update(amount)',
                       {'state_commit':'total += amount'}), inspect(src))
        for new in ['try service.update(amount) {} catch {}', 'if (amount > 1) service.update(amount);']:
            self.assertEqual(inspect(src.replace('service.update(amount);', new)), [])

    def test_modifiers_on_resolved_internal_forwarders(self):
        src = """contract Meter { address owner; uint cap;
        modifier onlyOwner(){require(msg.sender == owner); _;}
        function configure(uint n) external onlyOwner {applyCap(n);}
        function applyCap(uint n) private {cap = n;}
        }"""
        self.assertIn(('declared_authority_gate_on_delegated_effect', 'cap = n',
                       {'authority_modifier':'onlyOwner', 'internal_dispatch':'applyCap(n)'}), inspect(src))
        self.assertEqual(inspect(src.replace('cap = n;', 'uint temporary = n;')), [])

    def test_external_predicate_has_a_guard_and_a_specific_following_effect(self):
        src = """interface Limit {function max() external view returns(uint);}
        contract Meter {Limit service; uint cap;
        function configure(uint n) external {uint avail = service.max(); require(n <= avail); cap = n;}
        }"""
        self.assertIn(('external_value_gates_state_transition', 'n <= avail',
                       {'external_value':'service.max()', 'gated_effect':'cap = n'}), inspect(src))
        self.assertEqual(inspect(src.replace('require(n <= avail)', 'require(n <= 100)')), [])
        self.assertEqual(inspect(src.replace('require(n <= avail)', 'avail = 100; require(n <= avail)')), [])
