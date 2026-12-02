"""A shared callee is not a caller path between unrelated public entries."""
from tests.support.paths import PROJECT_ROOT
from collections import Counter
from pathlib import Path
import tempfile
import unittest

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import bindings
from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.evidence.model.test_evidence_packet import record

ROOT=PROJECT_ROOT
LABELS=['SWC-104','no_target']


def compiled_context(source, quotes):
    source='pragma solidity 0.4.26;'+source
    item=record(source,[('SWC-104',q) for q in quotes])
    with tempfile.TemporaryDirectory() as tmp:
        item=prepare_record(item,ROOT/'.local-runtime/solcx',Path(tmp)/'compile',
                            compiler=ROOT/'.local-runtime/solcx/solc-v0.4.26')
    if item['compiler_ast']['status']!='ok':raise AssertionError(item['compiler_ast'])
    prepared=prepare_evidence(item,LABELS);p=prepared['packet']
    reports={value:key for key,value in prepared['audit']['id_maps']['R'].items()}
    report=reports['PRIVATE_REPORT_CANARY_0']
    candidate=next(c for c in p['candidates'] if report in c['evidence_ids'])
    # Supply source-derived neighbouring bodies to the candidate, as a state
    # provider can. Their presence must not establish invocation applicability.
    candidate['evidence_ids']=[f['id'] for f in p['evidence'] if f['kind']!='report' or f['id']==report]
    counts=Counter(f['function_id'] for f in p['evidence'] if f['kind']=='operation')
    candidate['operation_inventory']=[dict(function_id=f['id'],indexed_operation_count=counts[f['id']])
                                      for f in p['evidence'] if f['kind']=='function']
    validate_packet(p)
    facts={f['id']:f for f in p['evidence']}
    roots=[facts[facts[reports[f'PRIVATE_REPORT_CANARY_{i}']]['operation_ids'][0]]['function_id']
           for i in range(len(quotes))]
    return p,candidate,roots


class InvocationContextScopeTests(unittest.TestCase):
    def test_shared_modifier_does_not_import_sibling_entry_or_its_gap(self):
        p,c,(entry,sibling)=compiled_context(
            'contract C{address owner;modifier gate(){if(msg.sender==owner)_;}'
            'function f(address a)public gate{a.call("target");}'
            'function g(address b)public gate{require(msg.sender==address(2));b.call("other");}}',
            ['a.call("target")','b.call("other")'])
        scope=bindings(p,c)
        self.assertIn(entry,scope['function_scope'])
        modifier=next(f['id'] for f in p['evidence'] if f.get('function_kind')=='modifier')
        self.assertIn(modifier,scope['function_scope'])
        self.assertNotIn(sibling,scope['function_scope'])
        foreign={f['id'] for f in p['evidence'] if f.get('function_id')==sibling}
        self.assertFalse(foreign & set(scope['protection_scope']))
        self.assertFalse(foreign & {g['evidence_id'] for g in grounded.gap_options(p,c)})

    def test_shared_internal_callee_does_not_make_its_other_caller_an_ancestor(self):
        p,c,(entry,sibling)=compiled_context(
            'contract C{uint n;function h(uint x)internal{n=x;}'
            'function f(address a)public{h(1);a.call("target");}'
            'function g(address b)public{h(2);require(n==2);b.call("other");}}',
            ['a.call("target")','b.call("other")'])
        scope=bindings(p,c)
        self.assertIn(entry,scope['function_scope'])
        helper=next(f['id'] for f in p['evidence'] if f.get('visibility')=='internal')
        self.assertIn(helper,scope['function_scope'])
        self.assertNotIn(sibling,scope['function_scope'])

    def test_report_inside_internal_helper_retains_actual_callers_and_checks(self):
        p,c,(helper,first,second)=compiled_context(
            'contract C{function h(address a)internal returns(bool){return a.call("target");}'
            'function f(address a)public{require(h(a));a.call("f");}'
            'function g(address a)public{bool ok=h(a);require(ok);a.call("g");}}',
            ['a.call("target")','a.call("f")','a.call("g")'])
        self.assertEqual(set(bindings(p,c)['function_scope']),{helper,first,second})
        guards={f['id'] for f in p['evidence'] if f.get('guard_kind')=='require'}
        self.assertTrue(guards <= set(bindings(p,c)['protection_scope']))

    def test_report_inside_modifier_retains_applying_entries_and_suffixes(self):
        p,c,(modifier,first,second)=compiled_context(
            'contract C{modifier gate(address a){a.call("target");_;}'
            'function f(address a)public gate(a){require(false);a.call("f");}'
            'function g(address a)public gate(a){require(true);a.call("g");}}',
            ['a.call("target")','a.call("f")','a.call("g")'])
        self.assertEqual(set(bindings(p,c)['function_scope']),{modifier,first,second})

    def test_modifier_calling_reported_helper_retains_its_actual_applications(self):
        p,c,(helper,first,second)=compiled_context(
            'contract C{function h(address a)internal returns(bool){return a.call("target");}'
            'modifier gate(address a){require(h(a));_;}'
            'function f(address a)public gate(a){require(false);a.call("f");}'
            'function g(address a)public gate(a){require(true);a.call("g");}}',
            ['a.call("target")','a.call("f")','a.call("g")'])
        modifier=next(f['id'] for f in p['evidence'] if f.get('function_kind')=='modifier')
        self.assertEqual(set(bindings(p,c)['function_scope']),{helper,modifier,first,second})


if __name__=='__main__':unittest.main()
