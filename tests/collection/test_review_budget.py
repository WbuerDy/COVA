from copy import deepcopy
import unittest

from scripts.audits.budget_review import allocate_review


def case(uid, offers):
    return dict(id=uid, snapshot_id=uid, families=[
        dict(family=f, priority=s, protected=p, sites=[{'ast_id':i+1}]) for i,(f,s,p) in enumerate(offers)])


class ReviewBudgetTests(unittest.TestCase):
    def test_budget_is_shared_and_retains_supplied_evidence(self):
        rows = [case('a',[('weak',0.1,False),('keep',0.05,True)]),
                case('b',[('second',0.85,False),('first',0.9,False)])]
        before = deepcopy(rows)
        result = allocate_review(rows, average=1.5)
        self.assertEqual([[o['family'] for o in r['families']] for r in result], [['keep'],['first','second']])
        self.assertEqual(result[0]['families'][0]['sites'], rows[0]['families'][1]['sites'])
        self.assertEqual(before, rows)

    def test_limit_works_with_empty_records_and_many_protected_candidates(self):
        rows = [case('a',[('x',0.8,True),('y',0.9,True)]),case('b',[])]
        self.assertEqual(allocate_review(rows, average=0.5)[0]['families'][0]['family'],'y')
        self.assertEqual(allocate_review(rows, average=0)[0]['families'],[])
        self.assertEqual(allocate_review(rows, average=3,max_per_contract=1)[0]['families'][0]['family'],'y')

    def test_tie_break_is_stable_and_malformed_offers_raise(self):
        rows = [case('b',[('x',0.5,False)]), case('a',[('x',0.5,False)])]
        self.assertEqual(allocate_review(rows, average=0.5)[1]['families'][0]['family'],'x')
        for bad in ([case('a',[('x',1,False),('x',2,False)])], [case('a',[('x',float('nan'),False)])], [rows[0],rows[0]]):
            with self.assertRaises(ValueError):
                allocate_review(bad)
        with self.assertRaises(ValueError):
            allocate_review(rows, average=-1)


class ReviewBindingTests(unittest.TestCase):
    def test_partial_refs_and_full_source_coordinates(self):
        from hashlib import sha256
        text = 'α\nx = y;\n'
        snap = sha256(text.encode()).hexdigest()
        node = dict(ast_id=9, file='contract.sol', snapshot_id=snap, compilation_id='build',
                    start=2, end=7, lines=[2], line=2, quote='x = y', related=[{'ast_id':10}])
        row = case('a',[('family',1,False)])
        row.update(source=text, snapshot_id=snap, filename='contract.sol')
        row['families'][0]['sites'] = [node]
        self.assertEqual(allocate_review([row]),[row])
        changes = [
            {'snapshot_id':'foreign'}, {'file':'other.sol'}, {'ast_id':True},
            {'ast_id':-2}, {'start':2,'end':20}, {'start':2,'end':2}, {'end':4},
            {'quote':'y = x'}, {'line':1}, {'lines':[1,2]}, {'lines':[2,2]},
            {'span':[2,6]}, {'related':[{'ast_id':11,'snapshot_id':'other'}]},
            {'related_evidence':[{'ast_id':12,'compilation_id':'other'}]},
            {'related':[{'ast_id':13,'start':8}]}, {'related':[None]},
            {'related':[{'ast_id':10,'start':0,'end':1,'line':2}]}
        ]
        for bad in changes:
            with self.subTest(bad=bad):
                copy = deepcopy(row)
                copy['families'][0]['sites'][0].update(bad)
                with self.assertRaises(ValueError):
                    allocate_review([copy])
        row['source'] += ' '
        with self.assertRaises(ValueError):
            allocate_review([row])

    def test_conflicting_node_coordinates_across_offers(self):
        row = case('a',[('one',1,False),('two',2,False)])
        row['families'][0]['sites'] = [{'ast_id':8,'line':2}]
        row['families'][1]['sites'] = [{'ast_id':7,'related':[{'ast_id':8,'line':4}]}]
        with self.assertRaises(ValueError):
            allocate_review([row])


class SealedOutputTests(unittest.TestCase):
    def test_idempotence_and_refusal(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from scripts.audits.budget_review import write_rows,write_sealed_bytes
        with TemporaryDirectory() as folder:
            p=Path(folder)/'runs'/'out.jsonl'
            write_rows(p,[{'n':1}])
            write_sealed_bytes(p,b'{"n":1}\n')
            with self.assertRaises(FileExistsError):
                write_rows(p,[{'n':2}])
            self.assertEqual(p.read_bytes(),b'{"n":1}\n')
            self.assertEqual(list(p.parent.iterdir()),[p])

    def test_concurrent_complete_outputs_and_failed_serialization(self):
        from concurrent.futures import ThreadPoolExecutor
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from threading import Barrier
        from scripts.audits.budget_review import write_rows,write_sealed_bytes
        with TemporaryDirectory() as folder:
            path=Path(folder)/'result'
            with self.assertRaises(ValueError):
                write_rows(path,[{'n':1},{'n':float('nan')}])
            self.assertEqual(list(path.parent.iterdir()),[])
            start=Barrier(4)
            payloads=[bytes([n])*8192 for n in range(4)]
            def contender(payload):
                start.wait()
                try:
                    write_sealed_bytes(path,payload)
                    return payload
                except FileExistsError:
                    return None
            with ThreadPoolExecutor(4) as pool:
                successes=[v for v in pool.map(contender,payloads) if v is not None]
            self.assertEqual(successes,[path.read_bytes()])
            self.assertIn(successes[0],payloads)
            self.assertEqual(list(path.parent.iterdir()),[path])
