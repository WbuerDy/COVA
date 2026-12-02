"""Product opt-in binds exact native coordinates and preserves bounded review chains."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.collection import category_candidates
from contract_evidence.collection.candidates import align_candidates
from contract_evidence.collection.operation_ranking import top_operations
from contract_evidence.evidence.model.family_judgment import build_judgment_material
from tests.collection.test_candidate_discovery_randomness import compiler_record


def aligned_report(quote='x + 1', *, source_point=False):
    source = 'pragma solidity ^0.4.24; // ü\ncontract C {function f(uint x) public pure returns (uint){\nreturn x + 1;\n}}'
    record = compiler_record(source, reports=[('SWC-101', quote)])
    start = source.index(quote)
    if source_point:
        record['evidence'][0]['source_point'] = dict(line=3, column=9, column_base=0, column_unit='character')
    else:
        record['evidence'][0]['source_byte_range'] = dict(start=len(source[:start].encode()), length=len(quote.encode()))
    return align_candidates(record)


def pt(n, line, *, file='A.sol', concrete=True, related=()):
    return dict(ast_id=n, file=file, snapshot_id='s', compilation_id='c', concrete=concrete,
                lines=[line], related_evidence=list(related))


class NativeReview(unittest.TestCase):
    def reserved(self, aligned):
        return category_candidates.build_category_candidates(aligned, shortlist=True, reserve_tool_coordinates=True)

    def test_opt_in_builds_exact_site_in_shortlist_and_card(self):
        aligned = aligned_report()
        old, = category_candidates.build_category_candidates(aligned, shortlist=True)
        self.assertEqual(top_operations(old), [])
        row, = self.reserved(aligned)
        site, = top_operations(row)
        self.assertEqual((site['quote'], site['lines'], site['native']['basis']), ('x + 1', [3], 'exact_bytes'))
        self.assertEqual(row['operation_shortlist'][0]['ast_id'], site['ast_id'])
        card = build_judgment_material(aligned, [row])['cards']['arithmetic']
        self.assertIn('native_tool_coordinate', [o['source'] for o in card['observations']])

    def test_point_and_unique_statement_value(self):
        for aligned, basis in [(aligned_report(source_point=True), 'single_line_column'),
                               (aligned_report('return x + 1'), 'exact_statement_value')]:
            row, = self.reserved(aligned)
            site, = top_operations(row)
            self.assertEqual((site['native']['basis'], site['quote']), (basis, 'x + 1'))

    def test_failed_excluded_refuted_and_stale_or_ambiguous_receipts_abstain(self):
        from contract_evidence.collection.native_review import native_review_sites
        sample = aligned_report()
        rid = sample['normalized_evidence'][0]['id']
        for target, field, value in [('run', 'status', 'failed'), ('run','model_identity',{'run_id':'m'}),
                ('alert','polarity','refute'), ('alert','parents',['local']), ('alert', 'source', 'foreign'),
                ('loc','is_ambiguous_expansion',True), ('loc','association_precision','inferred'),
                ('loc','ast_id',True), ('loc','function_ast_id',0), ('loc','compilation_id','foreign'),
                ('audit','file','other.sol'), ('audit','snapshot_id','foreign'),
                ('original','source_byte_range',{'start':0,'length':1}), ('excluded',None,None)]:
            row = copy.deepcopy(sample)
            if target == 'excluded':
                row['excluded_category_report_ids'] = [rid]
            else:
                {'run':row['tool_runs'][0], 'alert':row['normalized_evidence'][0],
                 'loc':row['semantic_alignment']['report_locations'][rid], 'audit':row['coordinate_audit'][rid],
                 'original':row['coordinate_audit'][rid]['original']}[target][field] = value
            with self.subTest(target=target,field=field):
                self.assertEqual(native_review_sites(row), {})

    def test_quote_only_line_only_and_type_conversion_do_not_reserve(self):
        from contract_evidence.collection.native_review import native_review_sites
        source = ('pragma solidity ^0.4.24; contract C {' 
                  'function f(uint x) public pure returns (uint){return uint(x);}}')
        for change in ({}, {'lines':[1]}, {'source_byte_range':{'start':source.index('uint(x)'), 'length':7}}):
            record = compiler_record(source, reports=[('SWC-101', 'uint(x)')])
            record['evidence'][0].update(change)
            with self.subTest(change=change):
                self.assertEqual(native_review_sites(align_candidates(record)), {})

    def test_opt_in_through_normal_inspect_cli(self):
        from contract_evidence.__main__ import main
        source = 'pragma solidity ^0.4.24; contract C {function f(uint x) public pure returns(uint){return x + 1;}}'
        record = compiler_record(source, reports=[('SWC-101','x + 1')])
        record['evidence'][0]['source_byte_range'] = dict(start=source.index('x + 1'), length=5)
        with tempfile.TemporaryDirectory() as temp:
            d = Path(temp)
            (d/'input.json').write_text(json.dumps([record]))
            self.assertEqual(main(['inspect','--records',str(d/'input.json'),'--output',str(d/'output.json'),
                                   '--reserve-tool-coordinates','--judgment-cards']),0)
            result, = json.loads((d/'output.json').read_bytes())
            row, = result['category_candidates']
            self.assertEqual(row['operation_shortlist'][0]['ast_id'], row['native_sites'][0]['ast_id'])
            self.assertIn('native_tool_coordinate',[o['source'] for o in
                          result['judgment_material']['cards']['arithmetic']['observations']])

    def test_two_valid_file_contexts_with_identical_compiler_ids(self):
        from contract_evidence.collection.native_review import native_review_sites
        aligned = aligned_report()
        source = aligned['normalized_evidence'][0]
        path, rid = source['file'], source['id']
        other = 'second.sol'
        aligned['files'][other] = copy.deepcopy(aligned['files'][path])
        aligned['normalized_evidence'].append(dict(source, file=other, id='second'))
        locs = aligned['semantic_alignment']['report_locations']
        locs['second'] = dict(locs[rid], file=other)
        audits = aligned['coordinate_audit']
        audits['second'] = dict(audits[rid], file=other,
                original=dict(audits[rid]['original'], id='second', file=other))
        points = native_review_sites(aligned)['arithmetic']
        self.assertEqual([p['file'] for p in points], [path, other])
        self.assertEqual(points[0]['ast_id'], points[1]['ast_id'])
        locs['second']['file'] = path
        self.assertEqual([p['file'] for p in native_review_sites(aligned)['arithmetic']], [path])

    def test_full_queue_preserves_concrete_lines_and_linked_evidence(self):
        from contract_evidence.collection.native_review import reserve_native_operations
        ranked = [pt(1,1,related=[pt(11,10)]),pt(2,2),pt(3,2,concrete=False)]
        tools = [pt(4,3)]
        result = reserve_native_operations(ranked,tools)
        self.assertEqual({p['ast_id'] for p in result},{1,2,4})
        self.assertEqual(next(p for p in result if p['ast_id']==1)['related_evidence'][0]['ast_id'],11)

    def test_same_line_native_replacement_and_duplicate_ast_id_in_different_files(self):
        from contract_evidence.collection.native_review import reserve_native_operations
        original=[pt(2,2),pt(3,3),pt(4,4)]
        tools=[pt(7,20),pt(8,2)]
        self.assertEqual({s['ast_id'] for s in reserve_native_operations(original,tools)}, {8,3,4})
        result=reserve_native_operations([pt(7,1)], [pt(7,1,file='B.sol')])
        self.assertEqual([(s['file'],s['ast_id']) for s in result],[('A.sol',7),('B.sol',7)])

    def test_only_available_native_is_linked_and_must_get_its_own_primary_receipt(self):
        from contract_evidence.collection.native_review import reserve_native_operations
        only_tool = dict(pt(7,7), report_id='native-7', basis='exact_bytes')
        result = reserve_native_operations([pt(1,1,related=[pt(7,7)])],[only_tool])
        self.assertEqual([s['ast_id'] for s in result],[1,7])
        self.assertEqual(result[1]['native']['report_id'],'native-7')
        self.assertEqual(result[0]['related_evidence'][0]['ast_id'],7)

    def test_spare_slots_skip_an_already_linked_native_node(self):
        from contract_evidence.collection.native_review import reserve_native_operations
        result=reserve_native_operations([pt(1,1,related=[pt(7,7)])],[pt(7,7),pt(8,8)])
        self.assertEqual([s['ast_id'] for s in result],[1,8])


if __name__ == '__main__':
    unittest.main()
