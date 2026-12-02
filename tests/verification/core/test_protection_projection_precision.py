"""Projection completeness and rollback origin stay compiler-bound."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from contract_evidence.evidence.model.evidence_packet import _function_structure, prepare_evidence, validate_packet
from tests.evidence.model.test_evidence_packet import LABELS, record

ROOT = PROJECT_ROOT


def compiled(source, category='SWC-101', quote='a*b'):
    from scripts.analysis.prepare_compiler_ast import prepare_record
    with tempfile.TemporaryDirectory() as tmp:
        item = prepare_record(record(source, [(category, quote)]), ROOT / '.local-runtime/solcx', Path(tmp)/'ast')
    if item['compiler_ast']['status'] != 'ok':
        raise AssertionError(item['compiler_ast'])
    return prepare_evidence(item, LABELS)['packet']


class ProtectionProjectionPrecisionTests(unittest.TestCase):
    # Omitting declaration/return completeness loses valid local postconditions.
    def test_complete_scalar_postcondition_body_has_distinct_flat_certificate(self):
        body = dict(nodeType='FunctionDefinition', modifiers=[], body=dict(nodeType='Block', statements=[
            dict(nodeType='VariableDeclarationStatement', declarations=[dict(nodeType='VariableDeclaration')], initialValue=dict(nodeType='Literal')),
            dict(nodeType='ExpressionStatement', expression=dict(nodeType='FunctionCall')),
            dict(nodeType='Return', expression=dict(nodeType='Identifier'))]))
        self.assertEqual(_function_structure(body), dict(body_shape='arithmetic_postcondition_body', modifier_count=0, branch_count=0))
        for forbidden in ('IfStatement', 'WhileStatement', 'InlineAssembly', 'ForStatement'):
            changed = copy.deepcopy(body)
            changed['body']['statements'].insert(1, dict(nodeType=forbidden))
            self.assertNotEqual(_function_structure(changed).get('body_shape'), 'arithmetic_postcondition_body')
        for expression in [dict(nodeType='Conditional'), dict(nodeType='TupleExpression', components=[{},{}]),
                           dict(nodeType='BinaryOperation', operator='&&', rightExpression=dict(nodeType='Assignment'))]:
            changed = copy.deepcopy(body); changed['body']['statements'][0]['initialValue']=expression
            self.assertNotEqual(_function_structure(changed).get('body_shape'), 'arithmetic_postcondition_body')

    # Exact assigned-result proofs need complete body metadata after pruning.
    def test_complete_assigned_result_keeps_exact_report_and_shape(self):
        p=compiled('pragma solidity 0.4.26;contract C{function f(address a,bool ok) public{ok=a.call("");require(ok);}}', 'SWC-104','a.call("")')
        facts={f['id']:f for f in p['evidence']};report=next(f for f in facts.values() if f['kind']=='report')
        call=next(f for f in facts.values() if f.get('operation')=='external_call')
        self.assertIn(call['id'],report.get('direct_operation_ids',[]))
        entry=facts[call['function_id']]
        self.assertEqual(entry.get('branch_count'),0)
        self.assertEqual(entry.get('modifier_count'),0)
        self.assertEqual(entry.get('body_shape'),'two_expressions')

    # Scalar declaration paths need their own completeness vocabulary.
    def test_boolean_result_declaration_keeps_complete_mandatory_path_metadata(self):
        from contract_evidence.verification.execution.evidence_result_guards import result_guard_constraints
        for body,count in [('bool ok=a.call("");require(ok);',0),
                           ('if(ready){bool ok=a.call("");require(ok);}',1)]:
            with self.subTest(body=body):
                source='pragma solidity 0.4.26;contract C{function f(address a,bool ready) public{'+body+'}}'
                p=compiled(source,'SWC-104','a.call("")')
                facts={f['id']:f for f in p['evidence']}
                call=next(f for f in facts.values() if f.get('operation')=='external_call')
                entry=facts[call['function_id']]
                self.assertEqual(entry.get('body_shape'),'result_guard_body')
                self.assertEqual(entry.get('branch_count'),count)
                report=next(f for f in facts.values() if f.get('kind')=='report')
                self.assertIn(call['id'],report.get('direct_operation_ids',[]))
                self.assertTrue(result_guard_constraints(p,p['candidates'][0])['blocking_proofs'])

    # Exact report binding is useful even when compiler completeness is absent.
    def test_lexical_report_binding_distinguishes_actual_call_from_fallback_quote(self):
        source='contract C{function f(address a) public{bool ok=a.call("");require(ok);}}'
        for quote,exact in [('a.call("")',True),('require(ok)',False)]:
            with self.subTest(quote=quote):
                p=prepare_evidence(record(source,[('SWC-104',quote)]),LABELS)['packet']
                report=next(f for f in p['evidence'] if f['kind']=='report')
                calls=[f['id'] for f in p['evidence'] if f.get('operation')=='external_call']
                self.assertTrue(calls)
                self.assertEqual(report.get('direct_operation_ids',[]),calls if exact else [])

    # A name shadow cannot grant compiler builtin rollback authority.
    def test_builtin_and_exact_boolean_reverter_have_distinct_origins(self):
        prefix='pragma solidity 0.4.26;contract C{'
        function='function f(uint a,uint b) internal returns(uint){uint c=a*b;assert(a==0||c/a==b);return c;}'
        for helper,origin in [('', 'compiler_builtin'),
            ('function assert(bool assertion) internal{if(!assertion){throw;}}','compiler_local_boolean_revert'),
            ('function assert(bool assertion) internal{}', None),
            ('function assert(bool assertion) internal{if(assertion){throw;}}', None),
            ('function assert(bool assertion) internal{if(!assertion){throw;}else{assertion=true;}}', None)]:
            with self.subTest(helper=helper):
                p=compiled(prefix+function+helper+'}')
                guard=next(f for f in p['evidence'] if f.get('guard_kind')=='assert')
                self.assertEqual(guard.get('rollback_check'),origin)
                if origin:
                    op=next(f for f in p['evidence'] if f.get('expression',{}).get('operator')=='*')
                    entry=next(f for f in p['evidence'] if f['id']==op['function_id'])
                    self.assertEqual(entry.get('body_shape'),'arithmetic_postcondition_body')
                    self.assertEqual(entry.get('branch_count'),0)
                validate_packet(p)

    # Legacy overridable helpers must not inherit a rollback promise from a base.
    def test_overridden_boolean_reverter_stays_unknown(self):
        source=('pragma solidity 0.4.26;contract C{function f(uint a,uint b) internal returns(uint){uint c=a*b;assert(a==0||c/a==b);return c;}'
                'function assert(bool assertion) internal{if(!assertion){throw;}}}'
                'contract D is C{function assert(bool assertion) internal{}}')
        p=compiled(source)
        guard=next(f for f in p['evidence'] if f.get('guard_kind')=='assert')
        self.assertNotIn('rollback_check',guard)

    # A projected contract fragment cannot certify absence of virtual overrides.
    def test_partial_compiler_unit_cannot_certify_local_reverter_dispatch(self):
        from scripts.analysis.prepare_compiler_ast import prepare_record
        source=('pragma solidity 0.4.26;contract C{function f(uint a,uint b) internal returns(uint){uint c=a*b;assert(a==0||c/a==b);return c;}'
                'function assert(bool assertion) internal{if(!assertion){throw;}}}')
        with tempfile.TemporaryDirectory() as tmp:
            item=prepare_record(record(source,[('SWC-101','a*b')]),ROOT/'.local-runtime/solcx',Path(tmp)/'ast')
        artifact=item['compiler_ast'];entry=next(iter(artifact['files'].values()))
        tree=entry['ast'];contract=next(n for n in tree['nodes'] if n.get('nodeType')=='ContractDefinition')
        snapshot=entry['snapshot_id']
        item['compiler_ast']=dict(ast=contract,provenance=dict(snapshot_id=snapshot,
            input_source=dict(sha256=snapshot),execution=dict(returncode=0,external_timeout=False)))
        p=prepare_evidence(item,LABELS)['packet']
        guard=next(f for f in p['evidence'] if f.get('guard_kind')=='assert')
        self.assertNotIn('rollback_check',guard)

    # Losing a positive custom declaration must not turn its no-op into assert.
    def test_missing_custom_assert_ast_cannot_become_a_builtin_rollback(self):
        from scripts.analysis.prepare_compiler_ast import prepare_record
        from contract_evidence.verification.arithmetic.evidence_postconditions import arithmetic_postconditions
        source=('pragma solidity 0.4.26;contract C{function f(uint a,uint b) internal returns(uint){uint c=a*b;assert(a==0||c/a==b);return c;}'
                'function assert(bool ok) internal{}}')
        with tempfile.TemporaryDirectory() as tmp:
            item=prepare_record(record(source,[('SWC-101','a*b')]),ROOT/'.local-runtime/solcx',Path(tmp)/'ast')
        full=prepare_evidence(item,LABELS)['packet']
        self.assertFalse(arithmetic_postconditions(full,full['candidates'][0]))
        entry=next(iter(item['compiler_ast']['files'].values()))
        tree=copy.deepcopy(entry['ast'])
        contract=next(n for n in tree['nodes'] if n.get('nodeType')=='ContractDefinition')
        contract['nodes']=[n for n in contract['nodes'] if not (n.get('nodeType')=='FunctionDefinition' and n.get('name')=='assert')]
        snapshot=entry['snapshot_id']
        item['compiler_ast']=dict(ast=tree,provenance=dict(snapshot_id=snapshot,
            input_source=dict(sha256=snapshot),execution=dict(returncode=0,external_timeout=False),
            compiler=dict(version='0.4.26')))
        partial=prepare_evidence(item,LABELS)['packet']
        guard=next(f for f in partial['evidence'] if f.get('guard_kind')=='assert')
        self.assertNotIn('rollback_check',guard)
        check=next(f for f in partial['evidence'] if f.get('operation')=='call')
        self.assertNotEqual(check['expression']['callee'],dict(kind='builtin',role='assert'))
        self.assertFalse(arithmetic_postconditions(partial,partial['candidates'][0]))

    # A legacy custom pure helper shares the builtin's displayed signature.
    def test_missing_legacy_pure_assert_declaration_remains_unknown(self):
        from contract_evidence.verification.arithmetic.evidence_postconditions import arithmetic_postconditions
        source=('pragma solidity 0.4.26;contract C{function f(uint a,uint b) internal returns(uint){uint c=a*b;assert(a==0||c/a==b);return c;}'
                'function assert(bool ok) internal pure{}}')
        result=subprocess.run([str(ROOT/'.local-runtime/solcx/solc-v0.4.26'),'--combined-json','ast','-'],
            input=source,text=True,capture_output=True,check=True)
        tree=json.loads(result.stdout)['sources']['<stdin>']['AST']
        contract=next(n for n in tree['children'] if n.get('name')=='ContractDefinition')
        contract['children']=[n for n in contract['children'] if not (
            n.get('name')=='FunctionDefinition' and n.get('attributes',{}).get('name')=='assert')]
        item=record(source,[('SWC-101','a*b')],compiler_ast=dict(ast=tree))
        item['compiler_ast']['provenance']['compiler']=dict(version='0.4.26')
        p=prepare_evidence(item,LABELS)['packet']
        guard=next(f for f in p['evidence'] if f.get('guard_kind')=='assert')
        self.assertNotIn('rollback_check',guard)
        self.assertFalse(arithmetic_postconditions(p,p['candidates'][0]))

    # An omitted imported declaration may have an ID above the main unit root.
    def test_imported_pure_noop_cannot_use_main_unit_legacy_builtin_domain(self):
        from contract_evidence.verification.arithmetic.evidence_postconditions import arithmetic_postconditions
        source=('pragma solidity 0.4.26;import "B.sol";contract C is B{'
                'function f(uint a,uint b) internal returns(uint){uint c=a*b;assert(a==0||c/a==b);return c;}}')
        dependency='pragma solidity 0.4.26;contract B{function assert(bool ok) internal pure{}}'
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            (directory/'A.sol').write_text(source)
            (directory/'B.sol').write_text(dependency)
            result=subprocess.run([str(ROOT/'.local-runtime/solcx/solc-v0.4.26'),'--combined-json','ast','A.sol'],
                cwd=directory,text=True,capture_output=True,check=True)
        original=json.loads(result.stdout)['sources']['A.sol']['AST']
        for remove_import in (False,True):
            with self.subTest(remove_import_node=remove_import):
                tree=copy.deepcopy(original)
                if remove_import:
                    tree['children']=[n for n in tree['children'] if n.get('name')!='ImportDirective']
                item=record(source,[('SWC-101','a*b')],compiler_ast=dict(ast=tree))
                item['compiler_ast']['provenance']['compiler']=dict(version='0.4.26')
                p=prepare_evidence(item,LABELS)['packet']
                guard=next(f for f in p['evidence'] if f.get('guard_kind')=='assert')
                self.assertNotIn('rollback_check',guard)
                self.assertFalse(arithmetic_postconditions(p,p['candidates'][0]))

    # ID allocation bounds are usable only for the full meaningful source unit.
    def test_truncated_legacy_source_unit_range_does_not_certify_builtin(self):
        source=('pragma solidity 0.4.26;contract C{function f(uint a,uint b) internal returns(uint){'
                'uint c=a*b;assert(a==0||c/a==b);return c;}}')
        result=subprocess.run([str(ROOT/'.local-runtime/solcx/solc-v0.4.26'),'--combined-json','ast','-'],
            input=source,text=True,capture_output=True,check=True)
        tree=json.loads(result.stdout)['sources']['<stdin>']['AST']
        start,length,file_id=map(int,tree['src'].split(':'))
        # The stdin exporter may count an appended newline; omit an actual
        # source token, not merely that exporter-added byte.
        tree['src']=f'{start}:{len(source.encode())-start-1}:{file_id}'
        item=record(source,[('SWC-101','a*b')],compiler_ast=dict(ast=tree))
        item['compiler_ast']['provenance']['compiler']=dict(version='0.4.26')
        p=prepare_evidence(item,LABELS)['packet']
        guard=next(f for f in p['evidence'] if f.get('guard_kind')=='assert')
        self.assertNotIn('rollback_check',guard)

    # Adding a new free-text or misplaced authority field must fail validation.
    def test_rollback_origin_is_a_guard_only_fixed_enum(self):
        p=prepare_evidence(record('contract C{function f(address a) public{a.call("");}}',[('SWC-104','a.call("")')]),LABELS)['packet']
        for value in ('compiler_builtin','compiler_local_boolean_revert','name_is_assert'):
            changed=copy.deepcopy(p);changed['evidence'][0]['rollback_check']=value
            with self.assertRaises(ValueError):validate_packet(changed)
        changed=copy.deepcopy(p)
        operation=next(f for f in changed['evidence'] if f.get('kind')=='operation')
        operation['expression']['rollback_check']='compiler_builtin'
        with self.assertRaises(ValueError):validate_packet(changed)

    def test_real_legacy_safemath_helper_is_not_lost_as_missing_structure(self):
        from contract_evidence.collection.candidate_discovery import discover_candidates
        records=json.loads((ROOT/'experiment_results/ours-current143-temp1-20261106-v2/inputs/SmartBugs-curated/records.json').read_text())
        item,_=discover_candidates(records[3],LABELS)
        p=prepare_evidence(item,LABELS)['packet']
        facts={f['id']:f for f in p['evidence']}
        product=next(f for f in facts.values() if f.get('operation')=='arithmetic' and f.get('expression',{}).get('operator')=='*'
                     and any(f['id'] in r.get('operation_ids',[]) for r in facts.values() if r['kind']=='report'))
        self.assertEqual(facts[product['function_id']].get('body_shape'),'arithmetic_postcondition_body')
        guards=[f for f in facts.values() if f.get('guard_kind')=='assert' and f.get('function_id')==product['function_id']]
        self.assertEqual([f.get('rollback_check') for f in guards],['compiler_local_boolean_revert'])
        self.assertTrue(any(product['id'] in r.get('direct_operation_ids',[]) for r in facts.values() if r['kind']=='report'))

    # Real legacy builtin references live outside the complete SourceUnit IDs.
    def test_real_legacy_checked_calls_keep_builtin_origin_without_new_type_identifier(self):
        from contract_evidence.collection.candidate_discovery import discover_candidates
        from contract_evidence.verification.execution.evidence_result_guards import result_guard_constraints
        records=json.loads((ROOT/'experiment_results/ours-current143-temp1-20261106-v2/inputs/SmartBugs-curated/records.json').read_text())
        for index in (121,122):
            with self.subTest(case=index+1):
                item,_=discover_candidates(records[index],LABELS)
                p=prepare_evidence(item,LABELS)['packet'];facts={f['id']:f for f in p['evidence']}
                candidate=next(c for c in p['candidates'] if c['category']=='SWC-104')
                guards=[facts[k] for k in candidate['evidence_ids'] if facts[k].get('guard_kind')=='require']
                self.assertTrue(guards)
                self.assertTrue(all(g.get('rollback_check')=='compiler_builtin' for g in guards))
                result=result_guard_constraints(p,candidate)
                self.assertTrue(result['unresolved_guard_ids'])
                self.assertTrue(any(row['false_effect']=='transaction_revert' for row in result['evaluations']))


if __name__=='__main__':unittest.main()
