import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.collection.category_candidates import build_category_candidates
from contract_evidence.evidence.model.cluster_binding import build_cluster_ledger
from contract_evidence.evidence.model.family_judgment import build_judgment_material
from contract_evidence.evidence.model.independent_release import publish_report
from tests.collection.test_candidate_discovery_randomness import compiler_record
from tests.evidence.model.test_cluster_binding import SOURCE


def fixture(second_tool='analyzer_b', source=SOURCE):
    record=compiler_record(source,reports=[('SWC-105','dest.transfer(amount)')])
    record['tool_runs'].append(dict(record['tool_runs'][0],id='second',tool=second_tool))
    record['evidence'].append(dict(record['evidence'][0],id='different_report',tool_run_id='second',source=second_tool))
    aligned=align_candidates(record)
    candidates=build_category_candidates(aligned,shortlist=True)
    f=next(c for c in candidates if c['family']=='access_control')
    candidates=[f,dict(family='primary',categories=['CUSTOM'],report_ids=[])]
    mat=build_judgment_material(aligned,candidates)
    ledger=build_cluster_ledger(aligned,candidates)
    family=f['family']
    group=next(g for g in ledger['families'][family]['groups'] if any(a['eligible'] for a in g['anchors']))
    a=next(a for a in group['anchors'] if a['eligible'])
    op=dict(file=a['file'],line=a['line'],end_line=a['end_line'],start=a['start'],end=a['end'],
            ast_id=a['ast_id'],anchor=a['id'],quote=a['code'])
    raw=dict(file=a['file'],line=a['line'],quote=mat['sources'][0]['lines'][str(a['line'])])
    w=dict(relation='independent',comparison='An independent loss remains.',operation=raw,consequence=raw)
    n=dict(task_id='t',group_id=group['id'],status='SUPPORTED',witness=dict(operation=op))
    snap=[u['snapshot'] for u in mat['sources']]
    base=dict(snapshots=snap,retained=['primary'],unconfirmed=[family],findings={'primary':{}},pending={})
    extra=dict(base,retained=['primary',family],unconfirmed=[],
               findings={'primary':{},family:dict(basis='independent_finding_with_native_witness',independent_witness=w,native_corroboration=[n])})
    differential=dict(snapshots=snap,primary='primary',findings={family:w},reviews={'primary':{},family:dict(status='supported',witness=w)})
    strict=dict(candidate_ledger={'primary':{},family:{}},findings={family:[n]})
    return mat,aligned,candidates,base,extra,differential,strict


class IndependentReleaseTests(unittest.TestCase):
    def test_exact_reports_from_distinct_tools_with_native_witness_extend_the_base(self):
        out=publish_report(*fixture())
        self.assertEqual(out['retained'],['access_control','primary'])
        self.assertEqual(out['findings']['access_control']['exact_tools'],['analyzer_b','slither'])

    def test_duplicate_analyzer_and_generated_proposals_are_not_two_tool_votes(self):
        for tool in ('slither','model_proposal','source_rule','neural_generator'):
            with self.subTest(tool=tool):
                out=publish_report(*fixture(second_tool=tool))
                self.assertEqual(out['retained'],['primary'])
                self.assertEqual(out['extension_audit']['access_control']['reason'],'insufficient_distinct_exact_tools')

    def test_comparative_primary_must_be_in_the_actual_base_report(self):
        args=fixture()
        args[-2]['primary']=None
        out=publish_report(*args)
        self.assertEqual(out['extension_audit']['access_control']['reason'],'no_published_comparison_primary')

    def test_different_operations_on_a_line_are_not_the_same_ast_witness(self):
        src=SOURCE.replace('dest.transfer(amount);','amount += 1; dest.transfer(amount);')
        out=publish_report(*fixture(source=src))
        self.assertEqual(out['extension_audit']['access_control']['reason'],'no_identical_source_and_native_operation')

    def test_same_numeric_ast_id_from_another_compilation_is_not_exact(self):
        args=fixture()
        args[1]['semantic_alignment']['report_locations']['different_report']['compilation_id']='stale'
        out=publish_report(*args)
        self.assertEqual(out['extension_audit']['access_control']['reason'],'insufficient_distinct_exact_tools')
