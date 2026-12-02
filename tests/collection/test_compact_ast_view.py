"""Source-coordinate and compiler-binding tests for the compact browsing view."""
import json
import subprocess
import unittest

from tests.support.paths import PROJECT_ROOT
from contract_evidence.source.compact_ast_view import build_compact_view


def ast_for(source):
    standard = {'language': 'Solidity', 'sources': {'X.sol': {'content': source}},
                'settings': {'outputSelection': {'*': {'': ['ast']}}}}
    result = subprocess.run([PROJECT_ROOT/'.local-runtime/solcx/solc-v0.8.28', '--standard-json'],
                            input=json.dumps(standard), text=True, capture_output=True, check=True)
    out = json.loads(result.stdout)
    assert not [r for r in out.get('errors', []) if r['severity'] == 'error'], out.get('errors')
    return out['sources']['X.sol']['ast']


SOURCE = '''// π — 注释
interface Widget { function answer(
    uint number) external view returns (uint); }
contract Ledger {
    uint n; uint rate; address admin;
    event Changed(uint n); uint total; error Stop();
    modifier ready() { require(msg.sender == admin); _; }
    function getTotal() external view returns (uint) { return total; }
    function getAdmin() external view returns (address) { return admin; }
    function readRate() internal view returns(uint) { return rate; }
    function calculated(uint x) external view returns(uint) { return n + x; }
    function applyRate() public ready { write(readRate()); }
    function write(uint v) internal { n = v; emit Changed(v); }
    function text() external pure returns(string memory) { return "https://x/*yes*/"; }
}
'''


class CompactAstTests(unittest.TestCase):
    def test_dependency_closure_filtering_and_same_line_declarations(self):
        view = build_compact_view(SOURCE, ast_for(SOURCE))
        rows = view['lines']
        self.assertNotIn(1, rows)
        self.assertNotIn(8, rows)
        self.assertTrue({7, 9, 10, 11, 12, 13} <= rows.keys())
        self.assertEqual(rows[6].strip(), 'uint total;')
        self.assertNotIn('event Changed', '\n'.join(rows.values()))
        self.assertNotIn('interface Widget', '\n'.join(rows.values()))
        self.assertTrue(any('Widget' in row['text'] for row in view['summaries']))
        fn = {r['name']: r for r in view['functions']}
        states = {r['name']: r['id'] for r in view['states']}
        self.assertEqual(fn['write']['writes'], [states['n']])
        self.assertNotIn(states['n'], fn['write']['reads'])
        self.assertEqual(fn['readRate']['reads'], [states['rate']])
        self.assertEqual(set(fn['applyRate']['calls']), {fn['write']['id'], fn['readRate']['id']})
        self.assertEqual(fn['applyRate']['modifiers'], [view['modifiers'][0]['id']])
        self.assertIn('msg.sender', view['modifiers'][0]['summary'])
        self.assertFalse(fn['getTotal']['visible'])

    def test_pins_file_id_validates_utf8_and_preserves_unicode_strings(self):
        source = '''/*中*/contract C {string s;
        function set() external {s = unicode"π// /*";} // comment
        }'''
        root = ast_for(source)
        view = build_compact_view(source, root, source_id=0)
        self.assertEqual(view['lines'][2].strip(), 'function set() external {s = unicode"π// /*";}')
        with self.assertRaises(ValueError):
            build_compact_view(source, root, source_id=1)
        fn = root['nodes'][0]['nodes'][1]
        original = fn['src'].split(':')
        fn['src'] = ':'.join(original[:2]+['12'])
        with self.assertRaises(ValueError):
            build_compact_view(source, root)
        fn['src'] = '3:1:0'  # middle of a CJK codepoint
        with self.assertRaises(ValueError):
            build_compact_view(source, root)

    def test_caller_and_storage_alias_binding_across_members_and_overloads(self):
        source = '''contract C {
        struct Row{uint n;} mapping(uint=>Row) rows; uint index; uint total;
        function update() external { Row storage r=rows[index]; r.n+=total; }
        function helper() internal view returns(uint) {return total;}
        function helper(uint v) internal pure returns(uint) {return v;}
        function work() external { total=helper(); }
        }'''
        view=build_compact_view(source, ast_for(source))
        states={v['name']:v['id'] for v in view['states']}
        update, zero, one, work=view['functions']
        self.assertEqual(update['writes'], [states['rows']])
        self.assertEqual(set(update['reads']), set(states.values()))
        self.assertEqual(work['calls'], [zero['id']])
        self.assertFalse(one['visible'])
        self.assertTrue(zero['visible'])

    def test_only_pinned_library_declarations_fold_and_summaries_are_separate(self):
        definition = '''abstract contract Context {
function _msgSender() internal view virtual returns (address) {
return msg.sender;
}
function _msgData() internal view virtual returns (bytes calldata) {
return msg.data;
}
function _contextSuffixLength() internal view virtual returns (uint256) {
return 0;
}
}'''
        for src,fold in [(definition,True),(definition.replace('return msg.sender;', 'return address(9);'),False)]:
            code=src+'\ncontract Other is Context {\nfunction who() public view returns(address) {return _msgSender();}\n}'
            view=build_compact_view(code,ast_for(code))
            context=view['contracts'][0]
            self.assertEqual(any(s['id']==context['id'] for s in view['summaries']),fold)
            self.assertEqual(3 in view['lines'],not fold)
            self.assertIn(13,view['lines'])

    def test_assembly_context_and_internal_call_visibility(self):
        source = '''contract A {
        uint value;
        function plain() internal view returns(uint){ return value; }
        function check(address a) external view returns(bool){ return msg.sender==a; }
        function origin() external view returns(address){return msg.sender;}
        function read() external view returns(uint out){ assembly { out := sload(value.slot) } }
        function work() external {value=plain()+this.read();}
        }'''
        view=build_compact_view(source,ast_for(source))
        f={v['name']:v for v in view['functions']}
        self.assertTrue(f['origin']['visible'])
        self.assertEqual(f['read']['reads'],[view['states'][0]['id']])
        self.assertEqual(set(f['work']['calls']),{f['plain']['id'], f['read']['id']})
        self.assertEqual(f['work']['internal_calls'],[f['plain']['id']])
