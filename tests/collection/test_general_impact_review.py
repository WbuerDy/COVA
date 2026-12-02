"""Compiler-bound cross-entry and numeric-flow review on synthetic Solidity only."""
import unittest

from tests.support.solidity_review import compile_review_context


def collect(body, family=None):
    from contract_evidence.collection.general_impact_review import general_impact_sites
    index, ctx = compile_review_context(body)
    rows = list(general_impact_sites(index, ctx, 'example.sol'))
    for row in rows:
        assert row['category'] == row['family'] and row['static_vote'] is False
        assert row['concrete'] and row['related'] == row['related_evidence']
        for point in [row, *row['related']]:
            node = ctx['nodes'][point['ast_id']]
            assert point['quote'] == index['source'][node['start']:node['end']]
            assert point['snapshot_id'] == ctx['snapshot_id'] and point['lines'] == node['lines']
    return [r for r in rows if family is None or r['family'] == family]


ARRAY = '''contract Samples {
    uint[] items; uint[] other; uint total;
    function add(uint n) external { items.push(n); }
    function sum() external { for(uint i=0; i<items.length; ++i) { total += items[i]; } }
}'''
GATE = '''contract Recorder {
    bool open; bool other; uint completed; Peer peer;
    function configure(bool b) external { open=b; }
    function perform() external { require(open); peer.record(7); completed++; }
}'''


class GeneralImpactReviewTests(unittest.TestCase):
    def test_array_growth_and_loop_effect_bind_same_declaration_and_distinct_entries(self):
        rows = collect(ARRAY)
        self.assertEqual([r['quote'] for r in rows], ['i<items.length'])
        self.assertEqual({p['quote'] for p in rows[0]['related']}, {'items.push(n)', 'total += items[i]'})
        for a, b in [('items.push(n)', 'other.push(n)'), ('i<items.length', 'i<3'),
                     ('i<items.length', 'i<items.length && i<5'),
                     ('items.push(n);', 'require(items.length<10); items.push(n);'),
                     ('items.push(n);', 'items.push(n); items.pop();'),
                     ('total += items[i];', 'if(i==2) break; total += items[i];'),
                     ('total += items[i];', 'uint value=items[i];')]:
            with self.subTest(replacement=b):
                self.assertFalse(collect(ARRAY.replace(a, b)))

    def test_phase_writer_guard_and_uncaught_dependency(self):
        rows = collect(GATE)
        self.assertEqual([r['quote'] for r in rows], ['peer.record(7)'])
        self.assertEqual({p['quote'] for p in rows[0]['related']}, {'open=b', 'require(open)', 'completed++'})
        for a, b in [('open=b', 'other=b'), ('open=b', 'open=true'),
                     ('peer.record(7);', 'try peer.record(7) {} catch {}'),
                     ('peer.record(7);', '(bool ok,) = address(peer).call("");'),
                     ('peer.record(7);', 'if(other) peer.record(7);')]:
            with self.subTest(replacement=b):
                self.assertFalse(collect(GATE.replace(a, b)))

    def test_explicit_unchecked_and_cast_need_value_consumption(self):
        source = '''contract Meter { uint value; mapping(uint=>uint) entries;
          function store(uint a, uint b) external { unchecked { value=a+b; } }
          function draw(uint a, uint b) external { unchecked { uint tmp=a-b; } entries[uint8(a)]=b; }
          function limit(uint a) external { value=uint8(a); }
          function sign(int a) external { value=uint(a); }
          function widen(uint8 a) external { value=uint(a); }
        }'''
        rows = collect(source, 'arithmetic')
        self.assertEqual({r['quote'] for r in rows}, {'a+b', 'value=uint8(a)', 'value=uint(a)'})
        self.assertEqual({r['rule'] for r in rows}, {'impact_unchecked_arithmetic', 'impact_narrowing_cast', 'impact_signedness_cast'})

    def test_one_hop_return_division_and_only_consumed_formal(self):
        source = '''contract Meter { uint value;
          function divide(uint a,uint b) private pure returns(uint){ return a/b; }
          function store(uint a,uint b) external { uint q=divide(a,b); value=q*10; }
          function put(uint used, uint ignored) private {value=used;}
          function record(uint a,uint b) external {put(uint8(a),uint16(b));}
          function other(uint a,uint b) external { uint q=divide(a,b); uint ignored=q*10; value=a; }
        }'''
        rows = collect(source, 'arithmetic')
        self.assertEqual({r['rule'] for r in rows}, {'impact_divide_before_multiply', 'impact_narrowing_cast'})
        quotient = next(r for r in rows if r['rule'] == 'impact_divide_before_multiply')
        self.assertEqual(quotient['quote'], 'q*10')
        self.assertTrue({'a/b', 'divide(a,b)', 'value=q*10'} <= {p['quote'] for p in quotient['related']})
        cast = next(r for r in rows if r['rule'] == 'impact_narrowing_cast')
        self.assertIn('uint8(a)', {p['quote'] for p in cast['related']})
        self.assertNotIn('uint16(b)', {p['quote'] for p in cast['related']})

    def test_numeric_asset_amount_excludes_receiver_data_and_discarded_value(self):
        rows = collect('''interface Token { function transfer(address to,uint amount) external returns(bool); }
          contract Meter {Token token; function go(address to,uint a) external {
            token.transfer(to,uint8(a)); uint seen=uint16(a); } }''', 'arithmetic')
        self.assertEqual([(r['rule'], r['quote']) for r in rows],
                         [('impact_narrowing_cast', 'token.transfer(to,uint8(a))')])

    def test_guard_in_entry_and_uncaught_operation_inside_one_helper(self):
        source = GATE.replace('peer.record(7); completed++;', 'advance(7);').replace(
            'function perform()', 'function advance(uint n) private {peer.record(n); completed++;} function perform()')
        rows = collect(source)
        self.assertEqual([r['quote'] for r in rows], ['peer.record(n)'])
        self.assertTrue({'open=b', 'require(open)', 'completed++', 'advance(7)'} <= {p['quote'] for p in rows[0]['related']})
        self.assertFalse(collect(source.replace('require(open); advance(7);', 'if(open) {require(open);} advance(7);')))

    def test_loop_without_full_traversal_and_writer_with_no_persistent_change(self):
        for source in (ARRAY.replace('uint i=0', 'uint i=items.length'),
                       GATE.replace('open=b;', 'open=b; open=true;'),
                       GATE.replace('open=b;', 'b=true; open=b;')):
            self.assertFalse(collect(source))

    def test_growth_with_independent_counter(self):
        rows = collect(ARRAY.replace('items.push(n);', 'items.push(n); total++;'))
        self.assertEqual([r['rule'] for r in rows], ['cross_entry_dynamic_array_work'])

    def test_enum_gate_and_required_local_external_status(self):
        source = """contract Demo {enum Phase {Start, Stop} Phase phase; uint rounds; address service;
          function configure() external {phase=Phase.Stop;}
          function advance() external { require(phase==Phase.Start);
            (bool ok,) = service.call(abi.encode(rounds)); require(ok); rounds++; }
        }"""
        rows = collect(source)
        self.assertEqual([r['quote'] for r in rows], ['service.call(abi.encode(rounds))'])
        self.assertTrue({'phase=Phase.Stop', 'require(phase==Phase.Start)', 'require(ok)', 'rounds++'} <=
                        {p['quote'] for p in rows[0]['related']})
        for a,b in [('phase=Phase.Stop', 'phase=Phase.Start'), ('require(ok);', ''),
                    ('require(ok);', 'require(!ok);')]:
            self.assertFalse(collect(source.replace(a,b)))

    def test_source_bound_growth_with_event_and_local_derivation(self):
        source = ARRAY.replace('uint[] items;', 'event Noted(uint n); uint[] items;').replace(
            'items.push(n);', 'uint v=n+1; items.push(v); emit Noted(v);')
        self.assertEqual([r['rule'] for r in collect(source)], ['cross_entry_dynamic_array_work'])
        self.assertFalse(collect(source.replace('items.push(v);', 'if(v>4) revert(); items.push(v);')))

    def test_absent_and_incomplete_sources_abstain(self):
        from contract_evidence.collection.general_impact_review import general_impact_sites
        from contract_evidence.source.alignment_scopes import verified_ast_context
        index, ctx = compile_review_context(ARRAY)
        self.assertEqual(general_impact_sites(index, None), [])
        push = next(n['id'] for n in ctx['raw'].values() if n.get('memberName') == 'push')
        index['ast_nodes'] = [n for n in index['ast_nodes'] if n.get('id') != push]
        self.assertEqual(general_impact_sites(index, verified_ast_context(index)), [])

    def test_single_unchecked_helper_return_and_zeroed_result(self):
        rows = collect('''contract Example {uint value;
            function combined(uint a,uint b) private pure returns(uint){unchecked {return a+b;}}
            function use(uint a,uint b) external {value=combined(a,b);}
            function masked(uint n) external {value=uint8(n)*0;}
            function step(uint n) external {unchecked {value+=n;}}
        }''', 'arithmetic')
        self.assertEqual({r['quote'] for r in rows}, {'a+b', 'value+=n'})
        direct = next(r for r in rows if r['quote']=='value+=n')
        self.assertEqual([(p['role'],p['quote']) for p in direct['related']], [('persistent_state_target','value')])

    def test_named_token_arguments_bind_amount_by_formal_or_abstain(self):
        source = """interface Token {function transfer(address dst,uint256 wad) external returns(bool);}
          contract Meter {Token token; function write(uint n) external {
            token.transfer({wad:1, dst:address(uint160(n))});
            token.transfer({dst:address(0), wad:uint8(n)});
            token.transfer({wad:uint16(n), dst:address(1)});
          }}"""
        rows = collect(source, 'arithmetic')
        self.assertFalse(any('uint160' in p['quote'] for r in rows for p in r['related']))
        self.assertEqual({r['quote'] for r in rows}, {'token.transfer({dst:address(0), wad:uint8(n)})',
                                                    'token.transfer({wad:uint16(n), dst:address(1)})'})

    def test_dead_sink_and_dead_helper_invocation_abstain(self):
        for stop in ('return;', 'revert();', 'if(n==0) {return;} else {revert();}'):
            source = 'contract Meter {uint v; function record(uint n) external {' + stop + ' v=uint8(n);}}'
            self.assertFalse(collect(source))
        source = 'contract Meter {uint v; function put(uint n) private {v=uint8(n);} function go(uint n) external {return; put(n);}}'
        self.assertFalse(collect(source))
        self.assertFalse(collect(ARRAY.replace('for(uint i', 'return; for(uint i')))
        self.assertTrue(collect('contract Meter {uint v; function go(uint n) external {if(n==0)return; v=uint8(n);}}'))

    def test_unchecked_fixed_identities_cannot_wrap(self):
        source = """contract Meter {uint value; int signed;
          function go(uint n) external {unchecked { value+=0; value-=0; value*=1; value*=0;
            value=n+0; value=0+n; value=n-0; value=n*1; value=1*n; value=n**1;
            signed/=1; value=n+2; }} }"""
        self.assertEqual([r['quote'] for r in collect(source, 'arithmetic')], ['n+2'])

    def test_dynamic_bound_alias_reversed_condition_and_conditional_effect(self):
        source = ARRAY.replace('items.push(n);', 'require(n>0); items.push(n);').replace(
            'for(uint i=0; i<items.length; ++i)', 'uint limit=items.length; for(uint i=0; limit>i; i+=1)').replace(
            'total += items[i];', 'if(items[i]>0){total += items[i];}')
        rows = collect(source)
        self.assertEqual([r['quote'] for r in rows], ['limit>i'])
        self.assertIn('items.length', [p['quote'] for p in rows[0]['related']])
        for old,new in [('require(n>0)', 'require(items.length<5)'), ('uint limit=items.length;', 'uint limit=items.length; limit=2;'),
                        ('if(items[i]>0)', 'if(i==2)break; if(items[i]>0)'), ('i+=1','i+=4'),
                        ('require(n>0);', 'n=items.length; require(n<5);'),
                        ('if(items[i]>0)', 'require(i<5); if(items[i]>0)')]:
            self.assertFalse(collect(source.replace(old,new)))

    def test_phase_dependency_need_not_precede_an_adjacent_local_write(self):
        solo = GATE.replace('completed++;', 'return;')
        rows = collect(solo)
        self.assertEqual([r['quote'] for r in rows], ['peer.record(7)'])
        self.assertLess(rows[0]['strength'], collect(GATE)[0]['strength'])
        self.assertNotIn('progress_write',[p['role'] for p in rows[0]['related']])
        self.assertFalse(collect(solo.replace('peer.record(7);', 'try peer.record(7) {} catch {}')))

    def test_typed_library_operators_and_value_preserving_cast(self):
        source = """library Calc {
          function first(uint a,uint b) internal pure returns(uint){return a/b;}
          function second(uint a,uint b) internal pure returns(uint){return a*b;} }
          contract Meter {using Calc for uint; uint value; function f(uint a,uint b,uint c) external {
            value=a.first(b).second(c); }}"""
        row, = collect(source)
        self.assertEqual(row['rule'],'impact_divide_before_multiply')
        self.assertTrue({'a/b','a*b','a.first(b)'} <= {p['quote'] for p in row['related']})
        for old,new in [('return a/b;', 'return a+b;'), ('return a*b;', 'return a+b;')]:
            self.assertFalse(collect(source.replace(old,new)))
        widening = 'contract Demo {uint value; function set(uint64 a,uint64 b,uint c) external {value=uint256(a/b)*c;}}'
        widened, = collect(widening)
        self.assertEqual(widened['rule'], 'impact_divide_before_multiply')
        self.assertIn('uint256(a/b)', [p['quote'] for p in widened['related']])

    def test_mismatched_snapshot_rejected(self):
        from contract_evidence.collection.general_impact_review import general_impact_sites
        index, ctx = compile_review_context(ARRAY)
        with self.assertRaises(ValueError):
            list(general_impact_sites(index, dict(ctx, snapshot_id='bad')))
