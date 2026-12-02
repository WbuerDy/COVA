"""Atomic coordinate contexts use genuine compiler ownership, never truth."""
import copy
import hashlib
import importlib
import unittest

from tests.source.test_semantic_dependencies import indexed
from contract_evidence.source.semantic_dependencies import _ASTView
from contract_evidence.source.source_index import _node_kind, build_program_index


def fixture(body, texts, *, legacy=False, suffix='', version='0.4.26'):
    source = ('pragma solidity ' + version + '; /* λ */ contract C { uint stored; '
              'function f(address a,uint n,bool flag) public returns(uint) {' + body + '}' + suffix + '}')
    index = indexed(source, version=version, legacy=legacy)
    view = _ASTView(index, 'contract.sol')
    anchors = []
    for text in texts:
        raw = next(raw for ident, raw in view.raw.items()
                   if source[view.normal[ident]['start']:view.normal[ident]['end']] == text
                   and _node_kind(raw) in {'BinaryOperation', 'FunctionCall', 'Assignment', 'MemberAccess', 'IfStatement', 'ForStatement'})
        anchors.append(dict(view.identity(raw), kind=_node_kind(raw)))
    return source, index, anchors


class AtomicSpanTests(unittest.TestCase):
    def setUp(self):
        try:
            self.api = importlib.import_module('contract_evidence.source.atomic_spans')
        except ModuleNotFoundError:
            self.fail('atomic statement coordinate API is missing')

    def extract(self, body, texts, **kwargs):
        source, index, anchors = fixture(body, texts, **kwargs)
        before = copy.deepcopy((index, anchors))
        value = self.api.atomic_statement_spans(index, 'contract.sol', anchors)
        self.assertEqual(before, (index, anchors))
        self.assertEqual(value['policy_id'], 'atomic-statement-v1')
        self.assertEqual(len(value['policy_sha256']), 64)
        for span in value['spans']:
            quote = source[span['start']:span['end']]
            self.assertEqual(span['quote_sha256'], hashlib.sha256(quote.encode()).hexdigest())
        return source, index, anchors, value

    def test_nearest_multiline_statements_nested_initializer_tuple_and_return(self):
        suffix = 'function pair(uint v) internal returns(uint,uint) { return (v,v); }'
        for legacy in (False, True):
            for statement in ['require(uint(\n n + 1\n) > 0\n);', 'uint result = uint(n + 1);',
                              '(uint result, uint other) = pair(n + 1);', 'return uint(n + 1);']:
                with self.subTest(legacy=legacy, statement=statement):
                    source, _, anchors, value = self.extract(statement + ' uint unrelated = 9;', ['n + 1'], legacy=legacy, suffix=suffix)
                    self.assertEqual(len(value['spans']), 1)
                    span = value['spans'][0]
                    self.assertEqual(source[span['start']:span['end']], statement)
                    self.assertEqual(span['origin_node_id'], anchors[0]['id'])
                    self.assertEqual(span['origin_ast_id'], anchors[0]['ast_id'])
                    self.assertEqual(value['unavailable'], [])

    def test_if_header_never_includes_branch_body(self):
        for legacy in (False, True):
            for header, body in [('if /* λ ) */\n((a.call("(\\\")"))) /* ) */ {', ' stored=2; } else { stored=3; }'),
                                 ('if (a.call())', ' stored=2; else stored=3;')]:
                text = 'a.call("(\\\")")' if 'λ' in header else 'a.call()'
                with self.subTest(legacy=legacy, header=header):
                    source, _, _, value = self.extract(header + body, [text], legacy=legacy)
                    span = value['spans'][0]
                    self.assertEqual(source[span['start']:span['end']], header)
                    self.assertEqual(span['witness']['kind'], 'control_header')

    def test_for_initializer_condition_update_have_complete_header_and_body_stays_statement(self):
        header = 'for /* ) λ */ (uint i=n+1; i<(n+2); i+=uint(n+3)) {'
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                source, _, _, value = self.extract(header + ' stored=n+4; }', ['n+1', 'n+2', 'n+3', 'n+4'], legacy=legacy)
                self.assertEqual(len(value['spans']), 4)
                quotes = [source[s['start']:s['end']] for s in value['spans']]
                self.assertEqual(quotes.count(header), 3)
                self.assertIn('stored=n+4;', quotes)

    def test_for_absent_clauses_and_unbraced_body(self):
        for legacy in (False, True):
            for header in ['for (; n+1>0;)', 'for (n=n+1;;)', 'for (;;n=n+1)']:
                with self.subTest(legacy=legacy, header=header):
                    source, _, _, value = self.extract(header + ' stored=3;', ['n+1'], legacy=legacy)
                    self.assertEqual(source[value['spans'][0]['start']:value['spans'][0]['end']], header)

    def test_unbraced_for_body_keeps_its_own_statement(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                source, _, _, value = self.extract('for (;n>0;) stored=n+4;', ['n+4'], legacy=legacy)
                self.assertEqual(len(value['spans']),1)
                span = value['spans'][0]
                self.assertEqual(source[span['start']:span['end']], 'stored=n+4;')
                self.assertEqual(span['boundary_kind'],'ExpressionStatement')

    def test_same_statement_origins_keep_distinct_identity_and_deterministic_order(self):
        source, index, anchors, value = self.extract('require(a.call() && a.send(n));', ['a.call()', 'a.send(n)'])
        self.assertEqual(len(value['spans']), 2)
        self.assertEqual(len({s['id'] for s in value['spans']}), 2)
        self.assertEqual(len({(s['start'],s['end']) for s in value['spans']}), 1)
        self.assertEqual(value, self.api.atomic_statement_spans(index, 'contract.sol', list(reversed(anchors))))

    def test_unsupported_control_and_modifier_origins_are_unavailable(self):
        for body, text, suffix in [('while(n+1>0) {stored=2;}', 'n+1', ''),
                                    ('stored=2;', 'n+1', 'modifier gate(uint v) { _; }')]:
            if suffix:
                source, index, anchors = fixture(body, ['stored=2'], suffix=suffix)
                source = source.replace('public returns', 'public gate(n+1) returns')
                index = indexed(source)
                view = _ASTView(index, 'contract.sol')
                raw = next(raw for ident,raw in view.raw.items() if source[view.normal[ident]['start']:view.normal[ident]['end']]=='n+1')
                anchors = [dict(view.identity(raw), kind=_node_kind(raw))]
                value = self.api.atomic_statement_spans(index, 'contract.sol', anchors)
            else:
                _, _, _, value = self.extract(body, [text])
            self.assertEqual(value['spans'], [])
            self.assertEqual(len(value['unavailable']), 1)

    def test_owner_snapshot_source_and_duplicate_ids_fail_closed(self):
        source, index, anchors = fixture('stored=n+1;', ['n+1'])
        for field, value in [('function_ast_id', 9999), ('snapshot_id', 'bad'), ('file', 'other.sol'), ('start', 0), ('kind', 'FunctionDefinition')]:
            changed = copy.deepcopy(anchors); changed[0][field] = value
            with self.subTest(field=field):
                result = self.api.atomic_statement_spans(index, 'contract.sol', changed)
                self.assertEqual(result['spans'], [])
                self.assertEqual(len(result['unavailable']), 1)
        for kind in ('source', 'duplicate_normal', 'duplicate_raw'):
            changed = copy.deepcopy(index)
            if kind == 'source': changed['source'] = source + ' '
            elif kind == 'duplicate_normal': changed['ast_nodes'].append(copy.deepcopy(changed['ast_nodes'][-1]))
            else: changed['compiler_ast']['ast']['nodes'].append(copy.deepcopy(changed['compiler_ast']['ast']['nodes'][-1]))
            with self.subTest(kind=kind):
                self.assertEqual(self.api.atomic_statement_spans(changed, 'contract.sol', anchors)['spans'], [])

    def test_malformed_for_mandatory_body_or_contradictory_clause_has_no_partial_credit(self):
        for legacy in (False, True):
            source, index, anchors = fixture('for (uint i=n+1; i<n+2; i+=n+3) { stored=2; }', ['n+1'], legacy=legacy)
            view = _ASTView(index, 'contract.sol')
            loop = next(raw for raw in view.raw.values() if _node_kind(raw) == 'ForStatement')
            if legacy: loop['children'][-1] = None
            else: loop['body'] = None
            index = build_program_index(source, index['snapshot_id'], index['compiler_ast'])
            value = self.api.atomic_statement_spans(index, 'contract.sol', anchors)
            self.assertEqual(value['spans'], [])
            self.assertEqual(value['unavailable'][0]['reason'], 'unsupported_or_invalid_atomic_boundary')

    def test_modern_emit_revert_and_unicode_offsets(self):
        for statement, suffix in [('emit E(n+1);', 'event E(uint v);'), ('revert E(n+1);', 'error E(uint v);')]:
            source, _, _, value = self.extract(statement, ['n+1'], suffix=suffix, version='0.8.33')
            span = value['spans'][0]
            self.assertEqual(source[span['start']:span['end']], statement)
