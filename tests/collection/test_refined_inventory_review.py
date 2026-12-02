"""Synthetic controls for uncapped location evidence in two already-nominated families."""
import unittest

from tests.support.solidity_review import compile_review_context


def collect(body):
    from contract_evidence.collection.refined_inventory_review import refined_inventory_sites
    index, ctx = compile_review_context(body)
    rows = list(refined_inventory_sites(index, ctx, 'example.sol'))
    for row in rows:
        assert row['location_only'] and not row['admission_eligible'] and not row['static_vote']
        assert row['concrete'] and row['related_evidence'] == row['related']
        assert row['family'] in {'access_control', 'denial_of_service'}
        for point in [row, *row['related']]:
            node = ctx['nodes'][point['ast_id']]
            assert (point['start'], point['end'], point['lines']) == (node['start'], node['end'], node['lines'])
            assert point['quote'] == index['source'][node['start']:node['end']]
            assert (point['snapshot_id'], point['compilation_id']) == (ctx['snapshot_id'], ctx['compilation_id'])
    return rows


class InventoryTests(unittest.TestCase):
    def test_mismatches_remain_distinct_before_ranking_and_uncertainty_is_explicit(self):
        source = '''contract Book {mapping(address=>uint) ledger;
          function permitted(address a) internal view virtual returns(bool){return ledger[a]!=0;}
          function opaque(address a) external {require(permitted(a)); --ledger[a];}
          function self(address a) external {require(a==msg.sender); --ledger[a];}
        ''' + ''.join('function f%d(address a,address b) external {require(b==msg.sender); --ledger[a];}\n'
                       % i for i in range(5)) + '}'
        rows = collect(source)
        pairs = [r for r in rows if r['rule'] == 'subject_mismatch']
        self.assertEqual(len({r['ast_id'] for r in pairs}), 5)
        self.assertTrue(all({'checked_principal', 'affected_principal'} <= {p['role'] for p in r['related']}
                            for r in pairs))
        unresolved = [r for r in rows if r['rule'] == 'unresolved_authority_effect']
        self.assertEqual(len(unresolved), 1)
        self.assertTrue(unresolved[0]['guard_scope_incomplete'])
        self.assertFalse(any(r['rule']=='missing_auth' for r in rows))

    def test_cross_entry_append_bound_and_effect(self):
        source = '''contract Book { uint[] xs; uint[] ys; uint total;
          function add(uint x) external {xs.push(x);}
          function record() external {for(uint i=0;i<xs.length;++i){total+=xs[i];}}
        }'''
        def joined(body):
            return [r for r in collect(body) if r['rule']=='cross_entry_collection_growth_loop_effect']
        [row] = joined(source)
        self.assertEqual(row['quote'], 'total+=xs[i]')
        self.assertTrue({'xs.push(x)','i<xs.length'} <= {p['quote'] for p in row['related']})
        for old, new in [('xs.push(x)','ys.push(x)'), ('total+=xs[i]','uint local=xs[i]'),
                         ('i<xs.length','i<5')]:
            with self.subTest(new=new):
                self.assertFalse(joined(source.replace(old,new)))

    def test_state_writer_and_dominating_phase_guard_before_persistent_effect(self):
        source = '''contract Job {bool enabled; bool other; uint done;
          function set(bool v) external {enabled=v;}
          function step() external {require(enabled); ++done;}
        }'''
        def joined(body):
            return [r for r in collect(body) if r['rule']=='cross_entry_state_gate_core_effect']
        [row] = joined(source)
        self.assertEqual(row['quote'], '++done')
        self.assertEqual({p['quote'] for p in row['related']}, {'enabled=v','require(enabled)'})
        for old, new in [('enabled=v','other=v'),('enabled=v','enabled=true'),
                         ('require(enabled); ++done;', 'if(other){require(enabled);} ++done;'),
                         ('require(enabled); ++done;', 'return; require(enabled); ++done;')]:
            with self.subTest(new=new):
                self.assertFalse(joined(source.replace(old,new)))

    def test_checked_status_from_mutable_receiver_and_required_following_effect(self):
        source = '''interface Check {function ok() external view returns(bool);}
        contract Job { Check service; Check other; uint done;
          function set(Check a) external {service=a;}
          function step() external {bool ready=service.ok(); require(ready); ++done;}
        }'''
        def joined(body):
            return [r for r in collect(body) if r['rule']=='cross_entry_required_external_status']
        [row] = joined(source)
        self.assertEqual(row['quote'], '++done')
        self.assertTrue({'service=a','service.ok()','require(ready)'} <= {p['quote'] for p in row['related']})
        for old, new in [('service=a','other=a'),('require(ready);',''),('require(ready);','require(ready || done==0);'),
                         ('require(ready);','ready=true; require(ready);'),('++done;', 'uint value=done;')]:
            with self.subTest(new=new):
                self.assertFalse(joined(source.replace(old,new)))
        self.assertTrue(joined(source.replace('bool ready=service.ok(); require(ready);','require(service.ok());')))

    def test_numeric_gate_and_nonrestricting_unsigned_bound(self):
        source = '''contract Job {uint limit; uint value;
          function set(uint n) external {limit=n;}
          function consume(uint n) external {require(n<=limit); value+=n;}
        }'''
        def joined(body):
            return [r for r in collect(body) if r['rule']=='cross_entry_state_gate_core_effect']
        self.assertEqual([r['quote'] for r in joined(source)], ['value+=n'])
        for test in ('limit>=0','limit==limit','n<=value'):
            self.assertFalse(joined(source.replace('n<=limit',test)))

    def test_phase_and_checked_external_status_lead_to_same_progress_write(self):
        source = '''interface Check {function ok() external view returns(bool);}
        contract Job {bool open; uint done; Check service;
          function set(bool b) external {open=b;}
          function run() external { require(open); bool ok=service.ok(); require(ok); ++done; }
        }'''
        def joined(body):
            return [r for r in collect(body) if r['rule']=='cross_entry_state_gate_core_effect']
        [row] = joined(source)
        self.assertEqual(row['quote'], '++done')
        self.assertTrue({'open=b', 'require(open)', 'service.ok()', 'require(ok)'} <= {p['quote'] for p in row['related']})
        self.assertFalse(joined(source.replace('require(ok);', '')))

    def test_foreign_context_is_rejected(self):
        from contract_evidence.collection.refined_inventory_review import refined_inventory_sites
        first, ctx = compile_review_context('contract A {}')
        _, other = compile_review_context('contract B {}')
        with self.assertRaises(ValueError):
            list(refined_inventory_sites(first, other, 'example.sol'))
