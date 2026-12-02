"""Source/compiler-bound structural hypotheses; no labels or analyzer fixtures."""
import copy
import importlib
import unittest
from tests.source.test_semantic_dependencies import indexed
from contract_evidence.source.source_index import build_program_index, _ast_walk, _node_kind
from contract_evidence.source.semantic_dependencies import build_semantic_graph


def program(body, version='0.4.26', members='', header=None, legacy=False):
    address = 'address payable' if version.startswith('0.8') else 'address'
    header = header or ('function f(' + address + ' a,uint n) public payable')
    source = 'pragma solidity ' + version + '; contract C { uint stored; bool locked; address owner; ' + header + ' {' + body + '} ' + members + '}'
    index = indexed(source, version, legacy)
    artifact = copy.deepcopy(index['compiler_ast'])
    artifact['provenance']['compiler'] = {'version': version}
    return build_program_index(source, index['snapshot_id'], artifact)


class StructureBlindSpotsTests(unittest.TestCase):
    def setUp(self):
        try:
            self.api = importlib.import_module('contract_evidence.source.blind_spots')
        except ModuleNotFoundError:
            self.fail('structure blind-spot API is not implemented')

    def detect(self, index):
        graph = build_semantic_graph(index, 'contract.sol')
        result = self.api.structure_blind_spots(index, 'contract.sol', graph)
        for hit in result['hits']:
            self.assertIn(hit['sink_id'], graph['nodes'])
            self.assertIn(hit['feature_id'], {f['id'] for f in result['features']})
            self.assertTrue(hit['witnesses'])
            self.assertEqual(hit['basis'], 'compiler_ast')
        return result

    def hits(self, index, rule):
        return [h for h in self.detect(index)['hits'] if h['rule_id'] == rule]

    def test_bs1_discarded_and_unused_bool_native_calls(self):
        for legacy in (False, True):
            for body in ('a.call();', 'bool ok=a.send(n);', 'bool ok=a.send(n); bool aliasOk=ok;'):
                with self.subTest(body=body, legacy=legacy):
                    hits = self.hits(program(body, legacy=legacy), 'BS1')
                    self.assertEqual(len(hits), 1)
                    self.assertEqual(hits[0]['swc_hypotheses'], ['SWC-104'])

    def test_bs1_consumed_returned_and_void_are_excluded(self):
        for body in ('require(a.send(n));', 'bool ok=a.send(n); require(ok);',
                     'bool ok=a.send(n); bool yes=ok; if(yes){stored=1;}', 'a.transfer(n);'):
            self.assertEqual(self.hits(program(body), 'BS1'), [], body)
        self.assertEqual(self.hits(program('return a.send(n);', header='function f(address a,uint n) public returns(bool)'), 'BS1'), [])

    def test_bs1_overwrite_kills_success_but_unknown_use_refuses(self):
        self.assertEqual(len(self.hits(program('bool ok=a.send(n); ok=true; require(ok);'), 'BS1')), 1)
        for body in ('bool ok=a.send(n); while(n>0){require(ok); n--;}',
                     'bool ok=a.send(n); helper(ok);'):
            result = self.detect(program(body, members='function helper(bool) internal {}'))
            self.assertFalse([h for h in result['hits'] if h['rule_id']=='BS1'])
            self.assertTrue(result['refusals'])

    def test_native_lookalike_send_and_require_are_not_builtin(self):
        index = program('bool ok=a.send(n); require(ok);', members='function require(bool) internal {}')
        self.assertEqual(self.hits(index, 'BS1'), [])  # unknown helper use, never native checked
        source = 'pragma solidity 0.4.26; contract C { function send(uint n) public returns(bool){return true;} function f(C a,uint n) public {a.send(n);} }'
        index = indexed(source)
        self.assertEqual(self.hits(index, 'BS1'), [])

    def test_bs2_dynamic_asset_exit_requires_complete_guard_scope(self):
        self.assertEqual(len(self.hits(program('a.transfer(n);'), 'BS2')), 1)
        for body in ('require(msg.sender==owner); a.transfer(n);', 'a.call();', 'stored=msg.value;'):
            self.assertEqual(self.hits(program(body), 'BS2'), [])
        self.assertEqual(self.hits(program('a.transfer(n);', header='constructor(address a,uint n) public'), 'BS2'), [])

    def test_bs2_exact_cei_effect_and_boolean_lock(self):
        hits = self.hits(program('a.call.value(stored)(); stored=0;'), 'BS2')
        self.assertTrue(any(h['variant']=='cei_same_storage' for h in hits))
        self.assertFalse(any(h['variant']=='cei_same_storage' for h in self.hits(program('a.call.value(stored)(); owner=a;'), 'BS2')))
        self.assertFalse(any(h['variant']=='cei_same_storage' for h in self.hits(program('require(!locked); locked=true; a.call.value(stored)(); stored=0; locked=false;'), 'BS2')))

    def test_bs2_modifiers_are_inspected_or_explicitly_unknown(self):
        header = 'function f(address a,uint n) public guarded'
        self.assertEqual(self.hits(program('a.transfer(n);', header=header, members='modifier guarded(){require(msg.sender==owner); _;}'), 'BS2'), [])
        self.assertEqual(len(self.hits(program('a.transfer(n);', header=header, members='modifier guarded(){require(nothing()); _;} function nothing() internal returns(bool){return true;}'), 'BS2')), 0)
        self.assertEqual(len(self.hits(program('a.transfer(n);', header=header, members='modifier guarded(){require(stored>0); _;}'), 'BS2')), 1)

    def test_bs2_unsupported_body_and_omitted_modifier_refuse(self):
        for body in ('while(n>0){n--;} a.transfer(n);', 'helper(); a.transfer(n);'):
            result = self.detect(program(body, members='function helper() internal {}'))
            self.assertFalse([h for h in result['hits'] if h['rule_id']=='BS2'])
            self.assertTrue(result['refusals'])
        index=program('a.transfer(n);', header='function f(address a,uint n) public guarded', members='modifier guarded(){require(msg.sender==owner); _;}')
        artifact=copy.deepcopy(index['compiler_ast'])
        fn=next(n for n,_ in _ast_walk(artifact['ast']) if _node_kind(n)=='FunctionDefinition')
        fn['modifiers']=[]
        altered=build_program_index(index['source'], index['snapshot_id'], artifact)
        self.assertEqual(self.hits(altered, 'BS2'), [])

    def test_bs3_origin_guard_and_environment_control(self):
        for legacy in (False, True):
            origin = self.hits(program('require(tx.origin==owner); a.transfer(n);', legacy=legacy), 'BS3')
            self.assertTrue(any(h['swc_hypotheses']==['SWC-115'] for h in origin))
            for body in ('if(block.timestamp%2==0){stored=n;}', 'if(block.number>n){a.transfer(n);}', 'require(block.timestamp>n); a.transfer(n);'):
                self.assertTrue(self.hits(program(body, legacy=legacy), 'BS3'), body)

    def test_bs3_bookkeeping_logging_and_unrelated_environment_do_not_hit(self):
        for body in ('stored=block.timestamp;', 'uint t=block.timestamp%2; a.transfer(n);', 'if(block.timestamp>n){emit Seen(n);}'):
            self.assertEqual(self.hits(program(body, members='event Seen(uint n);'), 'BS3'), [])

    def test_bs4_parameter_and_value_provenance_to_storage(self):
        for legacy in (False, True):
            for body in ('stored=n+1;', 'uint x=n; stored=x*2;', 'stored+=msg.value;'):
                self.assertEqual(len(self.hits(program(body, legacy=legacy), 'BS4')), 1, body)

    def test_bs4_unknown_modern_compiler_and_explicit_unchecked(self):
        index=program('stored=n+1;')
        index['compiler_ast']['provenance'].pop('compiler')
        self.assertEqual(self.hits(index, 'BS4'), [])
        self.assertEqual(self.hits(program('stored=n+1;', version='0.8.28'), 'BS4'), [])
        self.assertEqual(len(self.hits(program('unchecked{stored=n+1;}', version='0.8.28'), 'BS4')), 1)

    def test_bs4_overwrite_unknown_return_constants_and_no_state_path(self):
        for body in ('uint x=n; x=7; stored=x+1;', 'stored=7+1;', 'uint x=n+1; a.transfer(n);', 'stored=helper(n)+1;'):
            self.assertEqual(self.hits(program(body, members='function helper(uint) internal returns(uint){return 7;}'), 'BS4'), [], body)

    def test_bs4_explicit_guard_excludes_and_unrelated_guard_does_not(self):
        self.assertEqual(self.hits(program('require(n>=1); stored=n-1;'), 'BS4'), [])
        self.assertEqual(self.hits(program('uint x=n+1; require(x>=n); stored=x;'), 'BS4'), [])
        self.assertEqual(len(self.hits(program('require(msg.sender==owner); stored=n+1;'), 'BS4')), 1)

    def test_source_identity_registry_and_determinism(self):
        index=program('a.send(n); stored=n+1;')
        result=self.detect(index)
        self.assertEqual(result, self.detect(index))
        for feature in result['features']:
            self.assertLess(feature['end']-feature['start'], len(index['source'])//2)
            self.assertEqual(feature['file'], 'contract.sol')
            self.assertEqual(feature['snapshot_id'], index['snapshot_id'])
        graph=build_semantic_graph(index, 'other.sol')
        wrong=self.api.structure_blind_spots(index, 'contract.sol', graph)
        self.assertFalse(wrong['hits'])
        artifact=copy.deepcopy(index['compiler_ast'])
        artifact['provenance']['input_source']['sha256']='bad'
        bad=build_program_index(index['source'], index['snapshot_id'], artifact)
        self.assertEqual(self.hits(bad,'BS1'), [])

    def test_modern_tuple_success_slot_is_not_bytes_slot_and_try_refuses(self):
        for body,expected in (
            ('(bool ok, bytes memory data)=a.call("");',1),
            ('(bool ok, bytes memory data)=a.call(""); require(ok);',0),
            ('(bool ok, bytes memory data)=a.call(""); require(data.length>0);',1),
            ('(, bytes memory data)=a.call(""); require(data.length>0);',1)):
            self.assertEqual(len(self.hits(program(body,version='0.8.28'),'BS1')),expected,body)
        index=program('try this.g() returns(bool ok){a.send(n);} catch {}',version='0.8.28',members='function g() external returns(bool){return true;}')
        result=self.detect(index)
        self.assertFalse(result['hits'])
        self.assertTrue(result['refusals'])

    def test_bs4_arithmetic_to_balance_guard_and_precise_guard_uncertainty(self):
        self.assertTrue(self.hits(program('require(stored>=n+1); a.transfer(n);'),'BS4'))
        for body in ('require(n==0); stored=n+1;', 'require(n<=7); stored=n+1;',
                     'uint x=n+1; require(x!=0); stored=x;'):
            self.assertEqual(self.hits(program(body),'BS4'),[],body)

    def test_bs2_sender_alias_is_not_absent_guard(self):
        for body in ('address sender=msg.sender; require(sender==owner); a.transfer(n);',
                     'bool authorized=msg.sender==owner; require(authorized); a.transfer(n);'):
            self.assertEqual(self.hits(program(body),'BS2'),[],body)

    def test_bs3_now_blockhash_alias_and_builtin_lookalikes(self):
        for body in ('if(now>n){stored=n;}', 'uint t=block.timestamp; if(t%2==0){stored=n;}',
                     'if(uint(blockhash(n))%2==0){stored=n;}'):
            self.assertTrue(self.hits(program(body),'BS3'),body)
        source='pragma solidity 0.4.26; contract C {struct T{uint timestamp; address origin;} T block; T tx; uint stored; function f(uint n) public {if(block.timestamp>n){stored=n;} require(tx.origin==msg.sender); stored=n;} }'
        index=indexed(source)
        self.assertEqual(self.hits(index,'BS3'),[])

    def test_graph_partial_is_not_scope_completeness(self):
        index=program('a.send(n);',members='function g(uint n) public {while(n>0){n--;}}')
        result=self.detect(index)
        self.assertEqual(len([h for h in result['hits'] if h['rule_id']=='BS1']),1)
        self.assertTrue(result['refusals'])

    def test_input_provenance_is_additive_and_kills_overwrites(self):
        from contract_evidence.source.blind_spots import structure_blind_spots
        index=program('uint x=n; x=3; stored=x+msg.value;')
        graph=build_semantic_graph(index,'contract.sol'); original=copy.deepcopy(graph)
        result=structure_blind_spots(index,'contract.sol',graph)
        self.assertEqual(graph,original)
        write=next(n for n in graph['nodes'].values() if n['sink_kind']=='storage_write')
        sources=result['source_inputs'][write['id']]
        self.assertEqual(len(sources),1)
        aid=sources[0]['source_ast_id']
        span=next(n for n in index['ast_nodes'] if n['id']==aid)
        self.assertEqual(index['source'][span['start']:span['end']],'msg.value')

    def test_bs2_boolean_lock_alias_and_static_exit_exclusion(self):
        index=program('bool wasLocked=locked; require(!wasLocked); locked=true; a.call.value(stored)(); stored=0; locked=false;')
        self.assertFalse(any(h['variant']=='cei_same_storage' for h in self.hits(index,'BS2')))
        self.assertEqual(self.hits(program('a.staticcall("");',version='0.8.28'),'BS2'),[])

    def test_bs4_internal_parameters_are_not_external_inputs(self):
        index=program('stored=n+1;',header='function f(address a,uint n) internal')
        self.assertEqual(self.hits(index,'BS4'),[])

    def test_modern_magic_and_native_lowlevel_option_calls(self):
        self.assertTrue(self.hits(program('if(block.timestamp>n){stored=n;}',version='0.8.28'),'BS3'))
        self.assertTrue(self.hits(program('unchecked{stored+=msg.value;}',version='0.8.28'),'BS4'))
        index=program('a.call{value:n}("");',version='0.8.28')
        self.assertTrue(self.hits(index,'BS1'))
        self.assertTrue(self.hits(index,'BS2'))

    def test_safemath_and_overloaded_operators_refuse_unknown_output(self):
        members='using SafeMath for uint;'
        source='pragma solidity 0.4.26; library SafeMath {function add(uint a,uint b) internal pure returns(uint){return a+b;}} contract C {using SafeMath for uint; uint stored; function f(uint n) public {stored=n.add(1);} }'
        index=indexed(source)
        index['compiler_ast']['provenance']['compiler']={'version':'0.4.26'}
        self.assertEqual(self.hits(index,'BS4'),[])
        index=program('stored=n+1;')
        artifact=copy.deepcopy(index['compiler_ast'])
        op=next(n for n,_ in _ast_walk(artifact['ast']) if _node_kind(n)=='BinaryOperation')
        op['function']=999
        index=build_program_index(index['source'],index['snapshot_id'],artifact)
        self.assertEqual(self.hits(index,'BS4'),[])

    def test_missing_body_statement_cannot_prove_no_guard(self):
        index=program('require(msg.sender==owner); a.send(n);')
        artifact=copy.deepcopy(index['compiler_ast'])
        fn=next(n for n,_ in _ast_walk(artifact['ast']) if _node_kind(n)=='FunctionDefinition')
        fn['body']['statements']=fn['body']['statements'][1:]
        damaged=build_program_index(index['source'],index['snapshot_id'],artifact)
        self.assertFalse(self.detect(damaged)['hits'])

    def test_refusal_summary_is_reason_counted(self):
        result=self.detect(program('helper(); a.send(n);',members='function helper() internal {}'))
        summary=result['refusal_counts']
        self.assertGreaterEqual(summary.get('incomplete_or_unsupported_function_scope',0),4)

    def test_postwrite_numeric_guard_is_unknown_not_absent(self):
        result=self.detect(program('stored=n-1; require(n>=1);'))
        self.assertFalse([h for h in result['hits'] if h['rule_id']=='BS4'])
        self.assertGreater(result['refusal_counts'].get('unresolved_numeric_guard_semantics',0),0)

    def test_review_branch_success_trace_loss_is_explicit_unknown(self):
        result=self.detect(program('bool ok=a.send(n); if(n>0){ok=ok;} require(ok);'))
        self.assertFalse([h for h in result['hits'] if h['rule_id']=='BS1'])
        self.assertGreater(result['refusal_counts'].get('unresolved_branch_join_provenance',0),0)

    def test_review_branch_lock_trace_loss_is_explicit_unknown(self):
        body='bool gate=locked; if(n>0){gate=gate;} require(!gate); locked=true; a.call.value(stored)(); stored=0; locked=false;'
        result=self.detect(program(body))
        self.assertFalse([h for h in result['hits'] if h['rule_id']=='BS2' and h['variant']=='cei_same_storage'])
        self.assertGreater(result['refusal_counts'].get('unresolved_branch_join_provenance',0),0)

    def test_review_branch_input_trace_loss_is_explicit_unknown(self):
        result=self.detect(program('uint value=n; if(n>0){value=value;} stored=value+1;'))
        self.assertFalse([h for h in result['hits'] if h['rule_id']=='BS4'])
        self.assertGreater(result['refusal_counts'].get('unresolved_branch_join_provenance',0),0)

    def test_review_repeated_msg_value_overflow_guards_pre_and_post(self):
        for body in ('require(msg.value < uint(-1)); stored=msg.value+1;',
                     'stored=msg.value+1; require(msg.value < uint(-1));'):
            with self.subTest(body=body):
                result=self.detect(program(body))
                self.assertFalse([h for h in result['hits'] if h['rule_id']=='BS4'])
                self.assertGreater(result['refusal_counts'].get('unresolved_numeric_guard_semantics',0),0)

    def test_review_modifier_pre_and_post_arithmetic_guards_refuse(self):
        for modifier,body in (
            ('modifier guarded(){_; require(stored!=0);}', 'stored=n+1;'),
            ('modifier guarded(){require(msg.value < uint(-1)); _;}', 'stored=msg.value+1;')):
            with self.subTest(modifier=modifier):
                result=self.detect(program(body,header='function f(address a,uint n) public payable guarded',members=modifier))
                self.assertFalse([h for h in result['hits'] if h['rule_id']=='BS4'])
                self.assertGreater(result['refusal_counts'].get('unresolved_modifier_guard_semantics',0),0)
        # Equivalent native body postguard already refused before this review.
        control=self.detect(program('stored=n+1; require(stored!=0);'))
        self.assertFalse([h for h in control['hits'] if h['rule_id']=='BS4'])
        self.assertGreater(control['refusal_counts'].get('unresolved_numeric_guard_semantics',0),0)

    def test_review_repeated_builtin_input_keeps_exact_ast_witnesses(self):
        index=program('uint x=msg.value; stored=msg.value+n;')
        result=self.detect(index)
        hits=[h for h in result['hits'] if h['rule_id']=='BS4']
        self.assertEqual(len(hits),1)
        witnesses=[w for w in hits[0]['witnesses'] if w['kind']=='external_input_dataflow']
        value_witness=next(w for w in witnesses if _node_kind(next(n for n,_ in _ast_walk(index['compiler_ast']['ast']) if n.get('id')==w['source_ast_id']))=='MemberAccess')
        self.assertEqual(value_witness['source_ast_id'],value_witness['ast_ids'][0])
        span=next(n for n in index['ast_nodes'] if n['id']==value_witness['source_ast_id'])
        self.assertEqual(span['start'],index['source'].rindex('msg.value'))
