import copy
import importlib.util
import json
import unittest

from tests.evidence.model.test_evidence_focus import CASES
from tests.evidence.protocol.test_evidence_reasoning import ignored, LABELS
from contract_evidence.evidence.model.evidence_packet import prepare_evidence


def initialized_arithmetic():
    from tests.evidence.model.test_evidence_packet import record
    source='contract C {function f() public {uint x=2;uint y=x-1;}}'
    init=source.index('x=2');start=source.index('x-1');typ={'typeString':'uint256'}
    def literal(offset,value):
        return dict(id=offset,nodeType='Literal',kind='number',value=str(value),
            src=f'{offset}:1:0',typeDescriptions={'typeString':f'int_const {value}'})
    ast={'ast':dict(nodeType='SourceUnit',id=999,src=f'0:{len(source)}:0',nodes=[
        dict(nodeType='VariableDeclarationStatement',id=90,src=f'{init-5}:9:0',
             declarations=[dict(nodeType='VariableDeclaration',id=101,name='x',src=f'{init-5}:6:0',typeDescriptions=typ)],
             initialValue=literal(init+2,2)),
        dict(nodeType='BinaryOperation',id=100,operator='-',src=f'{start}:3:0',
             leftExpression=dict(id=start,nodeType='Identifier',name='x',referencedDeclaration=101,src=f'{start}:1:0',typeDescriptions=typ),
             rightExpression=literal(start+2,1),typeDescriptions=typ)])}
    item=record(source,[('SWC-101','x-1')],compiler_ast=ast)
    item['compiler_ast']['provenance']['compiler']={'version':'0.4.24'}
    return item


def answer(packet, *, risk='met', protection='not_applicable', verdict='supported', missing=None):
    c = packet['candidates'][0]
    facts = {f['id']: f for f in packet['evidence']}
    ops = [oid for key in c['evidence_ids'] if facts[key]['kind'] == 'report'
           for oid in facts[key].get('operation_ids', [])]
    witness = ops[:1] or [next(k for k in c['evidence_ids'] if facts[k]['kind'] != 'report')]
    return dict(checks={c['id']: dict(risk_observation='Conditional risk at ' + witness[0],
        risk_status=risk, risk_evidence=witness,
        protection_observation='Evaluate the actual local guard under the stated trigger.',
        protection_status=protection, protection_evidence=[], verdict=verdict,
        evidence=witness, reason='The cited operation establishes the conditional risk; evaluate applicable protection separately.',
        missing=missing or [])})


def unknown_loss(packet):
    c=packet['candidates'][0]
    report=next(f['id'] for f in packet['evidence'] if f['kind']=='report' and f['id'] in c['evidence_ids'])
    value=answer(packet,risk='unknown',verdict='insufficient',
        missing=[dict(kind='loss_mechanism',evidence_id=report,affects='risk')])
    value['checks'][c['id']]={'loss_claim':dict(mechanism='unestablished'),**value['checks'][c['id']]}
    return value


def selection_answer(data, candidate_id):
    """A complete grounded selection reply at the model transport boundary."""
    return dict(comparisons={key: dict(premise_status='established',
        observation='The supplied local mechanism premise is established.',
        evidence=check['evidence'][:1]) for key, check in data['group_checks'].items()
        if check['verdict']=='supported'}, candidate_id=candidate_id)


class GroundedTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.evidence.protocol.evidence_grounded'))
        from contract_evidence.evidence.protocol import evidence_grounded as g
        from contract_evidence.verification.core import evidence_grounding as rules
        self.g, self.rules = g, rules

    def test_resolved_modifier_is_not_missing_but_unknown_binding_is(self):
        p = copy.deepcopy(CASES['c087']['packet']); c = p['candidates'][0]
        gap = dict(kind='modifier_binding', evidence_id='G2')
        self.assertNotIn(gap, self.g.gap_options(p, c))
        next(f for f in p['evidence'] if f['id'] == 'G2')['alternatives'][0]['binding_status'] = 'unknown'
        self.assertIn(gap, self.g.gap_options(p, c))

    def test_unrelated_external_failure_is_not_discarded_call_protection_gap(self):
        p = CASES['c016']['packet']
        options = self.g.gap_options(p, p['candidates'][0])
        self.assertNotIn(dict(kind='call_target', evidence_id='D2'), options)
        self.assertNotIn(dict(kind='expression_structure', evidence_id='O5'), options)

    def test_observed_false_refutations_are_rejected(self):
        for name in ('c001', 'c094'):
            p = CASES[name]['packet']
            constraints = self.rules.constraints(p, p['candidates'][0])
            self.assertTrue(constraints['conditional_risk'])
            value = answer(p, risk='not_met', verdict='refuted')
            # The same contradiction is now excluded by the generation schema.
            with self.assertRaisesRegex(ValueError, 'invalid_grounded_reasoning'):
                self.g.parse_checks(json.dumps(value), p, LABELS)

    def test_unsigned_subtraction_rule_needs_types_nontrivial_operands_and_old_compiler(self):
        original = CASES['c094']['packet']
        for mutation in ('unknown_compiler', 'unknown_type', 'same_operands', 'constant_safe', 'zero_rhs'):
            p = copy.deepcopy(original)
            expr = next(f for f in p['evidence'] if f['id'] == 'O1')['expression']
            if mutation == 'unknown_compiler': p['compiler'] = dict(status='unknown')
            if mutation == 'unknown_type': expr.pop('type_family'); expr.pop('bits')
            if mutation == 'same_operands': expr['operands'][1] = copy.deepcopy(expr['operands'][0])
            if mutation == 'constant_safe': expr['operands'] = [dict(kind='literal', value=4), dict(kind='literal', value=2)]
            if mutation == 'zero_rhs': expr['operands'][1] = dict(kind='literal', value=0)
            self.assertFalse(self.rules.constraints(p, p['candidates'][0])['conditional_risk'], mutation)

    def test_callback_rule_does_not_generalize_to_other_recipient_or_precall_update(self):
        for mutation in ('receiver', 'before', 'unknown_path'):
            p = copy.deepcopy(CASES['c001']['packet'])
            call = next(f for f in p['evidence'] if f['id'] == 'O6')
            write = next(f for f in p['evidence'] if f['id'] == 'O8')
            if mutation == 'receiver': call['expression']['callee']['callee']['base']['base'] = dict(kind='symbol', id='V3')
            if mutation == 'before': write['order'] = 1
            if mutation == 'unknown_path': p['evidence'].append(dict(id='M99',kind='missing_fact',missing_kind='unresolved_control_flow',related_ids=['F4'],candidate_ids=['C1']));p['candidates'][0]['evidence_ids'].append('M99')
            self.assertFalse(self.rules.constraints(p, p['candidates'][0])['conditional_risk'], mutation)

    def test_protection_can_block_conditional_risk_but_other_function_guard_cannot(self):
        p = CASES['c001']['packet']; value = answer(p, protection='blocks', verdict='refuted')
        value['checks']['C1']['protection_evidence'] = ['G1']
        self.assertEqual(self.g.parse_checks(json.dumps(value), p, LABELS)[0][0]['verdict'], 'refuted')
        value['checks']['C1']['protection_evidence'] = ['G3']
        with self.assertRaises(ValueError): self.g.parse_checks(json.dumps(value), p, LABELS)

    def test_unknown_and_not_applicable_cannot_cite_unrelated_function_protection(self):
        p = CASES['c001']['packet']; c = p['candidates'][0]
        gap = next(o for o in self.g.gap_options(p, c) if o['evidence_id'] != 'G3')
        for protection, verdict in [('unknown', 'insufficient'), ('not_applicable', 'supported')]:
            value = answer(p, protection=protection, verdict=verdict,
                missing=[dict(gap, affects='protection')] if protection == 'unknown' else [])
            value['checks']['C1']['protection_evidence'] = ['G3']
            with self.assertRaises(ValueError): self.g.parse_checks(json.dumps(value), p, LABELS)
            with self.assertRaisesRegex(ValueError, 'grounded_protection_scope'):
                self.rules.validate_assessment(p, c, value['checks']['C1'])

    def test_unrelated_function_guard_is_not_a_decisive_control_gap(self):
        p = copy.deepcopy(CASES['c001']['packet']); c = p['candidates'][0]
        c['category'] = 'SWC-104'
        self.assertNotIn(dict(kind='control_flow', evidence_id='G3'), self.g.gap_options(p, c))

    def test_deferred_context_cannot_be_used_as_refutation_or_cited(self):
        from contract_evidence.evidence.model.evidence_focus import focus_packet
        p = focus_packet(CASES['c001']['packet']); c = p['candidates'][0]
        value = answer(p, protection='blocks', verdict='refuted')
        value['checks']['C1']['protection_evidence'] = ['G1']
        with self.assertRaises(ValueError): self.g.parse_checks(json.dumps(value), p, LABELS)
        gap = dict(kind='candidate_context', evidence_id='R1')
        self.assertIn(gap, self.g.gap_options(p, c))
        value = answer(p, protection='unknown', verdict='insufficient', missing=[dict(gap, affects='protection')])
        self.assertIsNone(self.g.parse_checks(json.dumps(value), p, LABELS)[1])

    def test_full_assessment_preserved_and_duplicate_text_removed(self):
        p = prepare_evidence(ignored(), LABELS)['packet']; value = answer(p)
        checks, _ = self.g.parse_checks(json.dumps(value), p, LABELS)
        self.assertEqual(checks[0]['assessment'], value['checks']['C1'])
        self.assertGreater(len(checks[0]['assessment']['reason']), 48)
        messages = self.g.render(p, LABELS, self.g.instruction(p), execution_order=True)
        data = json.loads(messages[1]['content'])
        self.assertNotIn('fact_reading', data)
        self.assertNotIn('\n', messages[1]['content'])
        self.assertIn('operation_bindings', data['reasoning_cards'][0])
        self.assertNotIn('PRIVATE_', json.dumps(messages))

    def test_selection_retains_risk_protection_witness_and_assessment(self):
        p = CASES['c025']['packet']; checks = []
        labels = sorted({c['category'] for c in p['candidates']} | {'no_target'})
        from contract_evidence.evidence.model.evidence_groups import select_packet
        for c in p['candidates']:
            sub = select_packet(p, [c['id']]); value = answer(sub)
            if c['category']=='SWC-116':value=unknown_loss(sub)
            if not any(f['kind'] == 'operation' for f in sub['evidence']):
                value = answer(sub, risk='unknown', verdict='insufficient',
                               missing=[dict(self.g.gap_options(sub, sub['candidates'][0])[0], affects='risk')])
                value['checks'][c['id']]['risk_evidence'] = []
                value['checks'][c['id']]['evidence'] = []
                if c['category']=='SWC-116':
                    value['checks'][c['id']]={'loss_claim':dict(mechanism='unestablished'),**value['checks'][c['id']]}
            checks.extend(self.g.parse_checks(json.dumps(value), sub, labels)[0])
        data = self.g.selection_data(p, checks, labels)
        self.assertEqual(data['compiler'],p['compiler'])
        for c in checks:
            self.assertEqual(data['group_checks'][c['candidate_id']]['assessment'], c['assessment'])
            self.assertTrue(set(c['assessment']['risk_evidence']) <= {f['id'] for f in data['evidence']})

    def test_native_grammar_supports_complete_bounded_observations(self):
        import xgrammar as xgr
        from contract_evidence.evidence.runtime.evidence_inference import output_constraint
        p = prepare_evidence(ignored(), LABELS)['packet']; value = answer(p)
        wire = output_constraint(self.g.response_format(p, LABELS), 'compact_grammar')
        compiled = xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(xgr.Grammar.from_ebnf(wire['structured_outputs']['grammar']))
        self.assertTrue(xgr.GrammarMatcher(compiled).accept_string(json.dumps(value,separators=(',',':'))))
        value['checks']['C1']['risk_observation'] = 'x' * 129
        self.assertFalse(xgr.GrammarMatcher(compiled).accept_string(json.dumps(value,separators=(',',':'))))

    def test_safe_unknown_and_report_only_remain_expressible(self):
        import xgrammar as xgr
        from contract_evidence.evidence.runtime.evidence_inference import output_constraint
        from scripts.analysis.validate_evidence_controls import controls, LABELS as control_labels
        cases=[]
        safe=prepare_evidence(controls()[0][0],control_labels)['packet']
        # Lexical flag identity establishes require(FALSE) if reached, not a
        # complete path certificate. Keep a compiled positive alongside it.
        safe_value=answer(safe,protection='unknown',verdict='insufficient')
        guard=next(f['id'] for f in safe['evidence'] if f.get('guard_kind')=='require')
        safe_value['checks']['C1']['protection_evidence']=[guard]
        safe_value['checks']['C1']['missing']=[dict(kind='control_flow',evidence_id=guard,affects='protection')]
        cases.append((safe,safe_value,control_labels,None))
        from tests.verification.execution.test_result_guard_precision import packet as result_packet
        certified=result_packet('ready=a.call("");require(ready);',True)
        certified_value=answer(certified,protection='blocks',verdict='refuted')
        certified_guard=next(f['id'] for f in certified['evidence'] if f.get('guard_kind')=='require')
        certified_value['checks']['C1']['protection_evidence']=[certified_guard]
        cases.append((certified,certified_value,control_labels,'no_target'))
        unknown=prepare_evidence(controls()[0][4],control_labels)['packet']
        guard=next(f['id'] for f in unknown['evidence'] if f.get('guard_kind')=='modifier_application')
        unknown_value=answer(unknown,protection='unknown',verdict='insufficient',missing=[dict(kind='modifier_binding',evidence_id=guard,affects='protection')])
        cases.append((unknown,unknown_value,control_labels,None))
        report_only=copy.deepcopy(CASES['c025']['packet'])
        from contract_evidence.evidence.model.evidence_groups import select_packet
        candidate=next(c for c in report_only['candidates'] if not any(f['kind']=='operation' and f['id'] in c['evidence_ids'] for f in report_only['evidence']))
        report_only=select_packet(report_only,[candidate['id']])
        report_value=answer(report_only,risk='unknown',verdict='insufficient',missing=[dict(self.g.gap_options(report_only,candidate)[0],affects='risk')])
        report_value['checks'][candidate['id']]['risk_evidence']=[]
        report_value['checks'][candidate['id']]['evidence']=[]
        if candidate['category']=='SWC-116':
            report_value['checks'][candidate['id']]={'loss_claim':dict(mechanism='unestablished'),**report_value['checks'][candidate['id']]}
        cases.append((report_only,report_value,control_labels,None))
        for packet,value,labels,expected in cases:
            parsed,prediction=self.g.parse_checks(json.dumps(value),packet,labels)
            self.assertEqual(prediction and prediction['label'],expected)
            wire=output_constraint(self.g.response_format(packet,labels),'compact_grammar')
            compiled=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(xgr.Grammar.from_ebnf(wire['structured_outputs']['grammar']))
            self.assertTrue(xgr.GrammarMatcher(compiled).accept_string(json.dumps(value,separators=(',',':'))))

    def test_prior_initialization_does_not_force_a_constant_safe_subtraction(self):
        p=self.g.prepare_evidence(initialized_arithmetic(),LABELS)['packet']
        self.assertFalse(self.rules.constraints(p,p['candidates'][0])['conditional_risk'])
        value=answer(p,risk='not_met',verdict='refuted')
        self.assertEqual(self.g.parse_checks(json.dumps(value),p,LABELS)[1]['label'],'no_target')
        value=answer(p,protection='blocks',verdict='refuted')
        value['checks']['C1']['protection_evidence']=['O1']
        self.assertEqual(self.g.parse_checks(json.dumps(value),p,LABELS)[1]['label'],'no_target')

    def test_caller_and_bound_helper_guards_remain_possible_protection_witnesses(self):
        from tests.evidence.model.test_evidence_packet import record
        sources=[
            'contract C {function f(address a) public {require(false); send(a);}function send(address a) internal {a.call("");}}',
            'contract C {function f(address a) public {bool ok=a.call(""); check(ok);}function check(bool ok) internal {require(ok);}}']
        for source in sources:
            p=self.g.prepare_evidence(record(source,[('SWC-104','a.call("")')]),LABELS)['packet']
            guard=next(f['id'] for f in p['evidence'] if f.get('guard_kind')=='require')
            self.assertIn(guard,self.rules.bindings(p,p['candidates'][0])['protection_scope'])
            value=answer(p,protection='blocks',verdict='refuted')
            value['checks']['C1']['protection_evidence']=[guard]
            self.assertEqual(self.g.parse_checks(json.dumps(value),p,LABELS)[1]['label'],'no_target')

    def test_local_result_overwrite_is_admissible_protection_counterevidence(self):
        from scripts.analysis.validate_evidence_controls import controls,LABELS as labels
        p=self.g.prepare_evidence(controls()[0][2],labels)['packet']
        write=next(f['id'] for f in p['evidence'] if f.get('operation')=='write'
                   and any(x.get('value') is True for x in f.get('expression',{}).get('operands',[])))
        value=answer(p,protection='does_not_block')
        value['checks']['C1']['protection_evidence']=[write]
        self.assertEqual(self.g.parse_checks(json.dumps(value),p,labels)[1]['label'],'SWC-104')

    def test_context_supplement_checks_original_identity_map(self):
        from tests.evidence.model.test_evidence_packet import record
        source='contract C {uint amount;function set() public {amount=1;}function f() public {msg.sender.call.value(amount)("");amount=0;}}'
        item=record(source,[('SWC-107','msg.sender.call.value(amount)("")')])
        prepared=self.g.prepare_evidence(item,LABELS);p=prepared['packet'];c=p['candidates'][0]
        gap=next(o for o in self.g.gap_options(p,c) if o['kind']=='candidate_context')
        with self.assertRaisesRegex(ValueError,'identity'):
            self.g.supplement_evidence(item,LABELS,p,{},[dict(candidate_id=c['id'],**gap)])


if __name__ == '__main__': unittest.main()
