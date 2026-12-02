"""Executable syntax boundaries from real local compiler ASTs, without labels."""
import copy
import hashlib
import unittest

from contract_evidence.source import evidence_slices as api
from contract_evidence.source.semantic_dependencies import _ASTView, _children, build_semantic_graph
from contract_evidence.source.slice_boundaries import if_header, syntax_boundary
from contract_evidence.source.source_index import _node_kind, build_program_index
from tests.source.test_semantic_dependencies import indexed


def material(body, text, *, legacy=False, version='0.4.26', suffix='', signature='public returns(uint)'):
    source = ('pragma solidity ' + version + '; contract C { uint stored; '
              'function f(address a,uint n,bool flag) ' + signature + ' {' + body + '}' + suffix + '}')
    index = indexed(source, version=version, legacy=legacy)
    files = {'contract.sol': dict(source=source, snapshot_id=index['snapshot_id'], index=index)}
    view = _ASTView(index, 'contract.sol')
    candidates = [raw for ident, raw in view.raw.items()
                  if source[view.normal[ident]['start']:view.normal[ident]['end']] == text]
    raw = next(raw for raw in candidates if _node_kind(raw) in {
        'FunctionCall', 'BinaryOperation', 'Assignment', 'IfStatement', 'MemberAccess'})
    seed = dict(view.identity(raw), kind=_node_kind(raw))
    return files, {'contract.sol': build_semantic_graph(index, 'contract.sol')}, [seed]


class SliceSyntaxTests(unittest.TestCase):
    def extract(self, body, text, **kwargs):
        files, graphs, seeds = material(body, text, **kwargs)
        before = copy.deepcopy((files, graphs, seeds))
        value = api.extract_evidence_slice(files, graphs, seeds)
        self.assertEqual(before, (files, graphs, seeds))
        self.assertTrue(api.validate_evidence_slice(value, files, seeds)['valid'])
        for segment in value['segments']:
            self.assertEqual(segment['quote'], files[segment['file']]['source'][segment['start']:segment['end']])
            self.assertEqual(segment['quote_sha256'], hashlib.sha256(segment['quote'].encode()).hexdigest())
        return value, files, graphs, seeds

    def test_nested_expressions_close_nearest_statement_compact_and_legacy(self):
        cases = [
            ('require(uint(n + 1) > 0);', 'n + 1'),
            ('require(a.call());', 'a.call()'),
            ('uint result = uint(n + 1);', 'n + 1'),
            ('(uint result, uint other) = pair(n + 1);', 'n + 1'),
            ('return uint(n + 1);', 'n + 1'),
        ]
        suffix = 'function pair(uint v) internal returns(uint,uint) { return (v,v); }'
        for legacy in (False, True):
            for statement, text in cases:
                with self.subTest(legacy=legacy, statement=statement):
                    value, _, _, seeds = self.extract(statement, text, legacy=legacy, suffix=suffix)
                    seed_segment = next(s for s in value['segments'] if s['role'] == 'seed')
                    self.assertEqual(seed_segment['quote'], statement)
                    witness = next(w for w in seed_segment['witnesses'] if w['kind'] == 'executable_statement')
                    self.assertEqual(witness['origin_ast_id'], seeds[0]['ast_id'])
                    self.assertEqual(witness['statement_ast_id'], seed_segment['ast_id'])

    def test_emit_and_revert_close_statement(self):
        for statement, suffix in [('emit E(n + 1);', 'event E(uint n);'),
                                  ('revert E(n + 1);', 'error E(uint n);')]:
            with self.subTest(statement=statement):
                value, _, _, _ = self.extract(statement, 'n + 1', version='0.8.28', suffix=suffix)
                self.assertEqual(next(s['quote'] for s in value['segments'] if s['role'] == 'seed'), statement)

    def test_if_headers_include_entire_condition_and_only_optional_opening_brace(self):
        cases = [
            ('if (a.call()) {', 'a.call()'),
            ('if (!a.call()) {', 'a.call()'),
            ('if ((a.call())) {', 'a.call()'),
            ('if (flag && (n + 1 > 0)) {', 'n + 1'),
            ('if /* λ ) */ (a.call("(\\\")")) /* ) */\n{', 'a.call("(\\\")")'),
            ('if\n(a.call())\n{', 'a.call()'),
        ]
        for legacy in (False, True):
            for header, text in cases:
                with self.subTest(legacy=legacy, header=header):
                    value, _, _, seeds = self.extract(header + ' stored = 2; } else { stored = 3; } uint gap = 7;', text, legacy=legacy)
                    segment = next(s for s in value['segments'] if s['role'] == 'seed')
                    self.assertEqual(segment['quote'], header)
                    witness = next(w for w in segment['witnesses'] if w['kind'] == 'control_header')
                    self.assertEqual(witness['origin_ast_id'], seeds[0]['ast_id'])
                    self.assertEqual(witness['if_ast_id'], segment['ast_id'])
                    self.assertFalse(any('stored =' in s['quote'] or 'gap' in s['quote'] for s in value['segments']))

    def test_unbraced_header_excludes_body_and_trailing_whitespace(self):
        value, _, _, _ = self.extract('if (a.call()) /* gap */ stored = 2; else stored = 3;', 'a.call()')
        self.assertEqual(next(s['quote'] for s in value['segments'] if s['role'] == 'seed'), 'if (a.call())')

    def test_enclosing_and_early_exit_conditions_have_separate_headers(self):
        for body, header in [('if (flag) { stored = n + 1; }', 'if (flag) {'),
                             ('if (!flag) { return 0; } stored = n + 1;', 'if (!flag) {')]:
            with self.subTest(body=body):
                value, _, _, _ = self.extract(body, 'n + 1')
                self.assertTrue(any(s['quote'] == header for s in value['segments']))
                self.assertFalse(any('return 0;' in s['quote'] for s in value['segments']))

    def test_disconnected_statement_not_joined_into_seed(self):
        value, _, _, _ = self.extract('uint needed = n + 1; uint gap = 7; require(needed > 0); stored = needed;', 'n + 1')
        self.assertEqual(next(s['quote'] for s in value['segments'] if s['role'] == 'seed'), 'uint needed = n + 1;')
        self.assertFalse(any('gap' in s['quote'] for s in value['segments']))

    def test_original_seed_still_drives_real_dependencies(self):
        value, _, _, _ = self.extract('uint needed = n + 1; uint gap = 7; require(needed + 2 > 0);', 'needed + 2')
        self.assertTrue(any(s['quote'] == 'uint needed = n + 1;' and s['role'] == 'dependency' for s in value['segments']))
        self.assertFalse(any('gap' in s['quote'] for s in value['segments']))

    def test_function_signature_and_loop_condition_are_not_promoted(self):
        value, _, _, _ = self.extract('stored = 1;', 'n + 1', signature='public gate(n + 1) returns(uint)',
                                      suffix='modifier gate(uint v) { _; }')
        self.assertEqual(next(s['quote'] for s in value['segments'] if s['role'] == 'seed'), 'n + 1')
        value, _, _, _ = self.extract('while (n + 1 > 0) { stored = 2; }', 'n + 1')
        self.assertEqual(next(s['quote'] for s in value['segments'] if s['role'] == 'seed'), 'n + 1')

    def test_raw_if_remains_invalid_seed(self):
        files, graphs, seeds = material('if (flag) { stored = 2; }', 'if (flag) { stored = 2; }')
        value = api.extract_evidence_slice(files, graphs, seeds)
        self.assertEqual(value['segments'], [])
        self.assertFalse(api.validate_evidence_slice(value, files, seeds)['valid'])

    def test_tampered_header_boundary_and_witness_fail_reconstruction(self):
        value, files, _, seeds = self.extract('if (a.call()) { stored = 2; }', 'a.call()')
        segment = next(s for s in value['segments'] if s['role'] == 'seed')
        self.assertEqual(segment['quote'], 'if (a.call()) {')
        for mutation in ('boundary', 'witness'):
            changed = copy.deepcopy(value)
            target = next(s for s in changed['segments'] if s['role'] == 'seed')
            if mutation == 'boundary':
                target['end'] += len(' stored = 2; }')
                target['quote'] = files['contract.sol']['source'][target['start']:target['end']]
                target['quote_sha256'] = hashlib.sha256(target['quote'].encode()).hexdigest()
            else:
                next(w for w in target['witnesses'] if w['kind'] == 'control_header')['condition_ast_id'] += 1
            self.assertFalse(api.validate_evidence_slice(changed, files, seeds)['valid'])

    def test_header_requires_source_tokens_and_contained_ast_children(self):
        files, _, seeds = material('if (a.call()) { stored = 2; }', 'a.call()')
        source = files['contract.sol']['source']
        view = _ASTView(files['contract.sol']['index'], 'contract.sol')
        parents = {child['id']: raw for raw in view.raw.values() for child in _children(raw)}
        raw = view.raw[seeds[0]['ast_id']]
        self.assertIsNotNone(syntax_boundary(raw, view, parents, source))
        header_start = source.index('if (')
        closing = source.index(') {', header_start)
        replacements = [(header_start, 'x'), (header_start + 3, '['),
                        (closing, ']'), (closing + 1, 'x'), (closing + 2, ';')]
        for offset, replacement in replacements:
            with self.subTest(offset=offset, replacement=replacement):
                altered = source[:offset] + replacement + source[offset + 1:]
                self.assertIsNone(syntax_boundary(raw, view, parents, altered))
        view.normal[raw['id']]['end'] = closing + 1
        self.assertIsNone(syntax_boundary(raw, view, parents, source))

    def test_whole_syntax_segment_omitted_when_custom_budget_exhausted(self):
        for body, text in [('require(uint(n + 1) > 0);', 'n + 1'),
                           ('if (a.call()) { stored = 2; }', 'a.call()')]:
            files, graphs, seeds = material(body, text)
            policy = api.SlicePolicy(max_segment_chars=len(text))
            value = api.extract_evidence_slice(files, graphs, seeds, policy=policy)
            self.assertEqual(value['segments'], [])
            self.assertEqual(value['guard_closure']['status'], 'partial')
            self.assertTrue(api.validate_evidence_slice(value, files, seeds, policy=policy)['valid'])

    def test_malformed_mandatory_body_is_explicitly_partial_without_header_credit(self):
        for legacy in (False, True):
            for bad_body in (None, False, True, 'bad', [], {}):
                with self.subTest(legacy=legacy, body=bad_body):
                    files, _, seeds = material('if (a.call()) { stored = 2; }', 'a.call()', legacy=legacy)
                    file = files['contract.sol']
                    parent = next(n for n in _ASTView(file['index'], 'contract.sol').raw.values()
                                  if _node_kind(n) == 'IfStatement')
                    if legacy:
                        parent['children'][1] = bad_body
                    else:
                        parent['trueBody'] = bad_body
                    file['index'] = build_program_index(file['source'], file['snapshot_id'], file['index']['compiler_ast'])
                    graphs = {'contract.sol': build_semantic_graph(file['index'], 'contract.sol')}
                    value = api.extract_evidence_slice(files, graphs, seeds)
                    self.assertEqual(value['guard_closure']['status'], 'partial')
                    self.assertTrue(any(x['reason'] == 'invalid_control_header_binding'
                                        and x['ast_id'] == parent['id']
                                        for x in value['guard_closure']['unresolved']))
                    self.assertTrue(all(s['quote'] in {'a.call()', 'a.call'} for s in value['segments']))
                    self.assertFalse(any(w['kind'] == 'control_header' for s in value['segments'] for w in s['witnesses']))
                    self.assertTrue(api.validate_evidence_slice(value, files, seeds)['valid'])

    def test_header_helper_rejects_invalid_mandatory_condition_types(self):
        files, _, seeds = material('if (a.call()) { stored = 2; }', 'a.call()')
        file = files['contract.sol']
        view = _ASTView(file['index'], 'contract.sol')
        original = next(n for n in view.raw.values() if _node_kind(n) == 'IfStatement')
        condition = original['condition']
        for bad_condition in (None, False, True, 'bad', [], {}):
            with self.subTest(condition=bad_condition):
                parent = copy.deepcopy(original)
                parent['condition'] = bad_condition
                self.assertIsNone(if_header(parent, condition, condition, [condition['id']], view, file['source']))


if __name__ == '__main__':
    unittest.main()
