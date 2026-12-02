"""Synthetic source-bound ASTs: no compiler/analyzer invocation needed."""
import copy
import hashlib
import importlib
import unittest

from contract_evidence.source.source_index import build_program_index
from contract_evidence.source.semantic_dependencies import build_semantic_graph


def sample(*, helper=False, modifier=False, nested=False, multiline=False, dependency=False):
    body = 'require(flag, unicode"λ"); uint gap = 7; stored = 2;'
    if dependency:
        body = body.replace('stored = 2', 'stored = gap')
    if helper:
        body = 'helper(); ' + body
    if nested:
        body = 'if(flag){' + body + '}'
    if multiline:
        body = '\n' + body.replace('; ', ';\n ') + '\n'
    source = 'contract C { uint stored; function f(bool flag) public' + (' onlyOwner' if modifier else '') + ' {' + body + '} }'
    digest = hashlib.sha256(source.encode()).hexdigest()
    serial = 10
    def node(node_kind, text, **fields):
        nonlocal serial
        serial += 1
        start = source.index(text)
        return dict(id=serial, nodeType=node_kind, src=f'{len(source[:start].encode())}:{len(text.encode())}:0', **fields)
    flag = node('Identifier', 'flag,', name='flag', referencedDeclaration=3)
    # Identifier stops before comma, unlike enclosing call.
    flag['src'] = flag['src'].replace(':5:', ':4:')
    require = node('FunctionCall', 'require(flag, unicode"λ")', expression=node('Identifier', 'require', name='require', referencedDeclaration=-18), arguments=[flag, node('Literal', 'unicode"λ"', value='λ')])
    check = node('ExpressionStatement', 'require(flag, unicode"λ");', expression=require)
    gap = node('VariableDeclarationStatement', 'uint gap = 7;', declarations=[node('VariableDeclaration', 'uint gap', name='gap')], initialValue=node('Literal', '7', value='7'))
    write_text = 'stored = gap' if dependency else 'stored = 2'
    write = node('Assignment', write_text, operator='=', leftHandSide=node('Identifier', 'stored =', name='stored', referencedDeclaration=2), rightHandSide=node('Literal', '7' if dependency else '2', value='2'))
    write['leftHandSide']['src'] = write['leftHandSide']['src'].replace(':8:', ':6:')
    if dependency:
        start=source.index('gap',source.index('stored ='))
        write['rightHandSide'] = dict(id=100,nodeType='Identifier',src=f'{len(source[:start].encode())}:3:0',name='gap',referencedDeclaration=gap['declarations'][0]['id'])
    statement = node('ExpressionStatement', write_text+';', expression=write)
    statements = [check, gap, statement]
    if helper:
        statements.insert(0, node('ExpressionStatement', 'helper();', expression=node('FunctionCall', 'helper()', expression=node('Identifier', 'helper', name='helper', referencedDeclaration=999), arguments=[])))
    if nested:
        inner = node('Block', '{require(flag, unicode"λ"); uint gap = 7; stored = 2;}', statements=statements)
        condition = node('Identifier', 'flag){', name='flag', referencedDeclaration=3)
        condition['src'] = condition['src'].replace(':6:', ':4:')
        statements = [node('IfStatement', body, condition=condition, trueBody=inner)]
    block = node('Block', '{' + body + '}', statements=statements)
    function = node('FunctionDefinition', source[source.index('function'):source.rindex(' }')], name='f', visibility='public', kind='function', body=block, parameters=dict(id=4,nodeType='ParameterList',src='0:0:0',parameters=[]), modifiers=[])
    if modifier:
        function['modifiers'] = [node('ModifierInvocation', 'onlyOwner', modifierName=node('IdentifierPath', 'onlyOwner', name='onlyOwner', referencedDeclaration=999))]
    state = node('VariableDeclaration', 'uint stored', name='stored', stateVariable=True)
    state['id'] = 2
    tree = dict(id=1, nodeType='SourceUnit', src=f'0:{len(source.encode())}:0', nodes=[dict(id=5,nodeType='ContractDefinition',name='C',src=f'0:{len(source.encode())}:0', nodes=[state, function])])
    artifact = dict(ast=tree, provenance=dict(snapshot_id=digest, input_source={'sha256':digest},execution={'returncode':0}))
    index = build_program_index(source, digest, artifact)
    files = {'c.sol': dict(source=source, snapshot_id=digest, index=index)}
    graph = build_semantic_graph(index, 'c.sol')
    seed = next(n for n in graph['nodes'].values() if n['ast_id'] == write['id'])
    return files, {'c.sol':graph}, [seed], artifact


class EvidenceSliceTests(unittest.TestCase):
    def setUp(self):
        try:
            self.api = importlib.import_module('contract_evidence.source.evidence_slices')
        except ModuleNotFoundError:
            self.fail('source-bound evidence slice API missing')

    def test_disconnected_gap_excluded_and_unicode_quote_exact(self):
        files, graphs, seeds, _ = sample()
        value = self.api.extract_evidence_slice(files, graphs, seeds)
        quotes = [s['quote'] for s in value['segments']]
        self.assertIn('stored = 2;', quotes)
        self.assertIn('require(flag, unicode"λ");', quotes)
        self.assertFalse(any('gap' in q for q in quotes))
        self.assertEqual(value['guard_closure']['status'], 'complete')
        for segment in value['segments']:
            self.assertEqual(segment['quote'], files['c.sol']['source'][segment['start']:segment['end']])
        self.assertTrue(self.api.validate_evidence_slice(value, files, seeds)['valid'])

    def test_budget_omits_whole_guard_and_cannot_claim_complete(self):
        files, graphs, seeds, _ = sample()
        policy = self.api.SlicePolicy(max_segments=1)
        value = self.api.extract_evidence_slice(files, graphs, seeds, policy=policy)
        self.assertEqual([s['quote'] for s in value['segments']], ['stored = 2;'])
        self.assertEqual(value['guard_closure']['status'], 'partial')
        self.assertTrue(value['guard_closure']['unresolved'])
        self.assertTrue(self.api.validate_evidence_slice(value, files, seeds, policy=policy)['valid'])

    def test_guard_deletion_and_coordinated_span_mutation_rejected(self):
        files, graphs, seeds, _ = sample()
        value = self.api.extract_evidence_slice(files, graphs, seeds)
        value['segments'] = [s for s in value['segments'] if 'require' not in s['quote']]
        value['guard_closure'].update(status='complete', obligations=[], unresolved=[])
        self.assertFalse(self.api.validate_evidence_slice(value, files, seeds)['valid'])
        poisoned = copy.deepcopy(files)
        altered_seeds = copy.deepcopy(seeds)
        altered_graph = copy.deepcopy(graphs)
        node = altered_seeds[0]
        node.update(start=0, end=len(files['c.sol']['source']))
        altered_graph['c.sol']['nodes'][node['id']].update(node)
        for ast in poisoned['c.sol']['index']['ast_nodes']:
            if ast['id'] == node['ast_id']:
                ast.update(start=node['start'], end=node['end'])
        forged = self.api.extract_evidence_slice(poisoned, altered_graph, altered_seeds)
        self.assertFalse(self.api.validate_evidence_slice(forged, files, altered_seeds)['valid'])

    def test_helpers_modifiers_and_nested_guard_closure(self):
        for variant in ('helper', 'modifier'):
            files, graphs, seeds, _ = sample(**{variant:True})
            value = self.api.extract_evidence_slice(files, graphs, seeds)
            self.assertEqual(value['guard_closure']['status'], 'partial', variant)
        files, graphs, seeds, _ = sample(nested=True)
        value = self.api.extract_evidence_slice(files, graphs, seeds)
        self.assertTrue(any(s['role']=='enclosing_condition' and s['quote']=='flag' for s in value['segments']))
        self.assertEqual(value['guard_closure']['status'], 'complete')

    def test_coarse_seed_refused_and_policy_types_strict(self):
        files, graphs, seeds, _ = sample()
        seed = copy.deepcopy(seeds[0]); seed['kind'] = 'FunctionDefinition'
        value = self.api.extract_evidence_slice(files, graphs, [seed])
        self.assertFalse(value['segments'])
        self.assertEqual(value['guard_closure']['status'], 'unavailable')
        for limit in (True, 0, -1, 1.5):
            with self.assertRaises(ValueError):
                self.api.SlicePolicy(max_segments=limit)

    def test_real_data_dependency_and_hop_exhaustion(self):
        files,graphs,seeds,_=sample(dependency=True)
        value=self.api.extract_evidence_slice(files,graphs,seeds)
        self.assertTrue(any(s['quote']=='uint gap = 7;' and s['role']=='dependency' for s in value['segments']))
        self.assertTrue(any(w['kind']=='data' for s in value['segments'] for w in s['witnesses']))
        limited=self.api.extract_evidence_slice(files,graphs,seeds,policy=self.api.SlicePolicy(max_hops=0))
        self.assertEqual(limited['guard_closure']['status'],'partial')
        self.assertFalse(any('uint gap' in s['quote'] for s in limited['segments']))

    def test_custom_require_and_missing_statement_ast_are_partial(self):
        files,graphs,seeds,_=sample()
        file=files['c.sol'];tree=file['index']['compiler_ast']['ast']
        from contract_evidence.source.source_index import _ast_walk
        for raw,_ in _ast_walk(tree):
            if raw.get('nodeType')=='Identifier' and raw.get('name')=='require':
                raw['referencedDeclaration']=999
        value=self.api.extract_evidence_slice(files,graphs,seeds)
        self.assertEqual(value['guard_closure']['status'],'partial')
        self.assertFalse(any(s['role']=='early_guard' for s in value['segments']))
        files,graphs,seeds,_=sample()
        tree=files['c.sol']['index']['compiler_ast']['ast']
        for raw,_ in _ast_walk(tree):
            if raw.get('nodeType')=='Block':
                raw['statements']=raw['statements'][1:]
        value=self.api.extract_evidence_slice(files,graphs,seeds)
        self.assertEqual(value['guard_closure']['status'],'partial')

    def test_forged_dependency_graph_cannot_add_gap_credit(self):
        files,graphs,seeds,_=sample()
        graph=graphs['c.sol']
        gap=next(n for n in graph['nodes'].values() if n['kind']=='VariableDeclarationStatement')
        graph['edges'].append(dict(id='forged',source=gap['id'],target=seeds[0]['id'],kind='data'))
        value=self.api.extract_evidence_slice(files,graphs,seeds)
        self.assertFalse(self.api.validate_evidence_slice(value,files,seeds)['valid'])

    def test_unseeded_external_helper_does_not_claim_complete_guard_closure(self):
        files,graphs,seeds,_=sample(helper=True)
        from contract_evidence.source.source_index import _ast_walk
        for raw,_ in _ast_walk(files['c.sol']['index']['compiler_ast']['ast']):
            if raw.get('nodeType')=='Identifier' and raw.get('name')=='helper':
                raw['typeDescriptions']={'typeString':'function () external returns (bool)'}
        value=self.api.extract_evidence_slice(files,graphs,seeds)
        self.assertEqual(value['guard_closure']['status'],'partial')
