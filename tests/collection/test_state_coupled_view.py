import unittest

from contract_evidence.source.state_coupled_view import build_modules


def function(i, name, start, end, *, reads=(), writes=(), calls=(), modifiers=(), public=True):
    return dict(id=i, name=name, contract_id=90, line=start, end_line=end,
                kind='function', visibility='external' if public else 'internal',
                signature=f'function {name}()', reads=list(reads), writes=list(writes),
                calls=list(calls), modifiers=list(modifiers), visible=True)


def coupled_fixture():
    return dict(
        lines={i:f'code_{i};' for i in range(1, 57)},
        contracts=[dict(id=90, signature='contract Unit is Base')],
        states=[dict(id=80, contract_id=90, signature='uint assets'),
                dict(id=81, contract_id=90, signature='uint epochs')],
        modifiers=[dict(id=30, contract_id=90, name='guard', signature='modifier guard()',
                        summary='checks operator', line=45, end_line=47, reads=[], writes=[],
                        calls=[22], modifiers=[], visible=True)],
        functions=[
            function(10, 'first', 2, 9, writes=(80,), calls=(20,), modifiers=(30,)),
            function(11, 'second', 10, 17, writes=(81,), calls=(21,)),
            function(12, 'third', 18, 25, reads=(80,), calls=(20,), modifiers=(30,)),
            function(13, 'fourth', 26, 33, reads=(81,), calls=(21,)),
            function(20, 'helperA', 34, 38, public=False),
            function(21, 'helperB', 39, 44, public=False),
            function(22, 'guardHelper', 48, 51, public=False),
        ],
        summaries=[dict(text='standard-base summary', line=52, end_line=52)])


class StateCoupledViewTests(unittest.TestCase):
    def test_short_source_preserves_sparse_original_coordinates(self):
        view = coupled_fixture()
        view['lines'] = {4:'  one();', 198:'   two();'}
        module, = build_modules(view, threshold=2)
        self.assertEqual(module['mode'], 'single')
        self.assertEqual(module['body_lines'], [4, 198])
        self.assertEqual(module['body_text'], '4 |   one();\n198 |    two();')
        self.assertNotIn('standard-base summary', module['body_text'])
        self.assertIn('standard-base summary', module['skeleton'])

    def test_partition_keeps_state_partners_and_dependency_bodies(self):
        view = coupled_fixture()
        modules = build_modules(view, threshold=30, target_lines=30)
        self.assertEqual(len(modules), 2)
        first = next(m for m in modules if 4 in m['body_lines'])
        second = next(m for m in modules if 11 in m['body_lines'])
        self.assertIsNot(first, second)
        self.assertIn(20, first['body_lines'])
        self.assertIn(28, second['body_lines'])
        self.assertTrue(set(range(34,39)) | set(range(45,52)) <= set(first['body_lines']))
        self.assertTrue(set(range(39,45)) <= set(second['body_lines']))
        self.assertEqual(set().union(*(set(m['body_lines']) for m in modules)), set(view['lines']))
        for module in modules:
            self.assertEqual(module['mode'], 'coupled')
            self.assertIn('contract Unit is Base', module['skeleton'])
            self.assertIn('uint epochs', module['skeleton'])
            self.assertIn('uint assets', module['skeleton'])
            self.assertIn('checks operator', module['skeleton'])
            self.assertLessEqual(len(module['skeleton'].splitlines()), 15)
            self.assertEqual(module['body_text'].splitlines(),
                             [f"{line} | {view['lines'][line]}" for line in module['body_lines']])
        self.assertIn('function second()', first['skeleton'])
        self.assertIn('function first()', second['skeleton'])
        view['functions'].reverse()
        self.assertEqual(modules, build_modules(view, threshold=30, target_lines=30))

    def test_single_oversize_function_remains_intact_with_reason(self):
        view = dict(lines={line:'x;' for line in range(1, 310)}, contracts=[], modifiers=[],
                    states=[], summaries=[], functions=[function(1, 'large', 1, 309)])
        module, = build_modules(view)
        self.assertEqual(len(module['body_lines']), 309)
        self.assertTrue(module['stats']['indivisible'])
        self.assertTrue(module['stats']['over_200_lines'])

    def test_guards_on_internal_callees_and_shared_helpers_reach_both_blocks(self):
        view = coupled_fixture()
        helper_a, helper_b = view['functions'][4:6]
        helper_a['name'] = helper_b['name'] = 'update'
        helper_a['modifiers'] = [30]
        helper_b['modifiers'] = [30]
        for root in view['functions'][:4]:
            root['modifiers'] = []
        modules = build_modules(view, threshold=30, target_lines=30)
        self.assertEqual(len(modules), 2)
        for module in modules:
            self.assertTrue(set(range(45,52)) <= set(module['body_lines']))

    def test_each_module_guard_summary_preserves_visible_guard_without_annotation(self):
        view = coupled_fixture()
        del view['modifiers'][0]['summary']
        view['lines'][46] = '   require(scopeFlag);'
        for module in build_modules(view, threshold=30, target_lines=30):
            self.assertIn('require(scopeFlag);', module['skeleton'])
            self.assertNotIn('46 | ', module['skeleton'])

    def test_folded_declarations_are_rendered_once_and_do_not_reinflate_library_bodies(self):
        view = coupled_fixture()
        view['contracts'] += [dict(id=500, signature='interface I', name='I'),
                              dict(id=501, signature='contract Standard', name='Standard')]
        iface = function(600, 'query', 1, 1)
        iface.update(visible=False, contract_id=500)
        view['functions'].append(iface)
        view['modifiers'].append(dict(id=601, name='lock', contract_id=501,
                                      signature='modifier lock()', visible=False, line=1, end_line=1,
                                      summary='internal implementation hidden by the folder'))
        view['summaries'] += [
            dict(id=500, text='interface I { function query(); }', line=1, end_line=1),
            dict(id=501, text='Known check before entry', line=1, end_line=1),
        ]
        for module in build_modules(view, threshold=30, target_lines=30):
            self.assertEqual(module['skeleton'].count('function query()'), 1)
            self.assertNotIn('internal implementation hidden', module['skeleton'])
            self.assertIn('modifier lock()', module['skeleton'])
            self.assertIn('Known check before entry', module['skeleton'])

    def test_external_references_are_not_expanded_as_internal_calls(self):
        view = coupled_fixture()
        view['functions'][0]['calls'].append(11)  # source-bound external reference
        view['functions'][0]['internal_calls'] = [20]
        modules = build_modules(view, threshold=30, target_lines=30)
        relevant = next(m for m in modules if 4 in m['body_lines'])
        self.assertNotIn(11, relevant['body_lines'])

    def test_skeleton_includes_removed_getters_and_stays_compact_without_truncating(self):
        view = coupled_fixture()
        for number in range(75):
            getter = function(1000 + number, f'read{number}', 56, 56)
            getter['visible'] = False
            view['functions'].append(getter)
        for module in build_modules(view, threshold=30, target_lines=30):
            self.assertLessEqual(len(module['skeleton'].splitlines()), 15)
            self.assertIn('function read74()', module['skeleton'])
            self.assertIn('function read0()', module['skeleton'])

    def test_long_file_uses_at_most_four_blocks_and_lists_physical_overruns(self):
        view = dict(lines={i:'op();' for i in range(1, 1001)}, contracts=[], modifiers=[],
                    states=[], summaries=[], functions=[
                        function(i, f'f{i}', 1+100*i, 100+100*i) for i in range(10)])
        modules = build_modules(view)
        self.assertEqual(len(modules), 4)
        self.assertTrue(any(module['stats']['over_200_lines'] for module in modules))
        self.assertEqual(set().union(*(set(m['body_lines']) for m in modules)), set(view['lines']))
