import copy
import json
from pathlib import Path
import unittest

try:
    from contract_evidence.data import neural_native_supervision as native
except ImportError:
    native = None

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / 'datasets/neural-anchors-public-20261117-v2'


class NativeSourceAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(native, 'native source admission is not implemented')

    def test_exact_train_validation_allowlist_retains_frozen_groups_and_dependencies(self):
        result = native.build_native_allowlist(CORPUS, root=ROOT)
        self.assertEqual(result['counts'], {'train': {'sources': 218, 'groups': 147},
                                           'validation': {'sources': 53, 'groups': 39}})
        self.assertEqual(len(result['sources']), 271)
        self.assertFalse(any(Path(p).name == 'test.jsonl' for p in result['accessed_files']))
        self.assertEqual(sum(bool(s['dependencies']) for s in result['sources']), 3)
        self.assertFalse(set(s['group_id'] for s in result['sources']) & set(result['denied_test_groups']))

    def test_compiler_cache_requires_original_primary_filename_source_id_and_dependencies(self):
        row = json.loads((CORPUS / 'train.jsonl').read_text().splitlines()[0])
        cache = json.loads((CORPUS / 'compiler' / (row['provenance']['compiler_cache_key'] + '.json')).read_text())
        valid = native.validate_compiler_cache(row, cache)
        self.assertEqual(valid['source_sha256'], row['provenance']['source_sha256'])
        for mutate in ('filename', 'source_id', 'dependency', 'binary'):
            bad = copy.deepcopy(cache)
            if mutate == 'filename': bad['filename'] = 'renamed.sol'
            if mutate == 'source_id': bad['source_id'] = 99
            if mutate == 'dependency': bad['input']['sources']['invented.sol'] = {'content': 'contract Stub {}'}
            if mutate == 'binary': bad['compiler_sha256'] = '0' * 64
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                native.validate_compiler_cache(row, bad)

    def test_frozen_assignment_denies_test_excluded_and_conflicting_source_groups(self):
        frozen = {'source_hashes': ['a', 'b', 'c', 'd'], 'groups': [
            {'group_id': 'ga', 'split': 'train', 'excluded': False},
            {'group_id': 'gb', 'split': 'test', 'excluded': False},
            {'group_id': 'gc', 'split': 'train', 'excluded': True},
            {'group_id': 'ga', 'split': 'test', 'excluded': False}]}
        with self.assertRaisesRegex(ValueError, 'conflicting'):
            native.frozen_assignments(frozen)
        frozen['groups'][3]['group_id'] = 'gd'
        assigned, denied = native.frozen_assignments(frozen)
        self.assertEqual(denied, {'gb', 'gc', 'gd'})
        self.assertEqual(assigned['a']['split'], 'train')


class NativeSupervisionQualityTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(native, 'native supervision is not implemented')

    def test_incompatible_and_style_reports_never_relabel_public_positives(self):
        target = {'swc_id': 'SWC-107', 'ast_node_id': 7}
        positive = {'target': target, 'atomic_group_id': 'atomic-7', 'finding_id': 'f',
                    'geometry_verified': True, 'quality': 'exact_quoted_operation'}
        known = {'source': 'slither', 'native_rule_id': 'timestamp', 'category': 'SWC-116'}
        self.assertEqual(native.classify_native_match(known, positive)['accepted'], False)
        style = {'source': 'slither', 'native_rule_id': 'naming-convention', 'category': 'unknown'}
        self.assertEqual(native.classify_native_match(style, positive)['reason'], 'reviewed_style_rule')
        weak = dict(positive, quality='function_level_accusation')
        unknown = {'source': 'smartcheck', 'native_rule_id': 'UNMAPPED_REAL_RULE', 'category': 'unknown'}
        self.assertFalse(native.classify_native_match(unknown, weak)['accepted'])
        accepted = native.classify_native_match(unknown, positive)
        self.assertTrue(accepted['accepted'])
        self.assertEqual(accepted['quality'], 'unmapped_rule_risk_context')
        known['native_rule_id'] = 'reentrancy-eth'; known['category'] = 'SWC-107'
        self.assertEqual(native.classify_native_match(known, positive)['quality'], 'known_swc_auxiliary')

    def test_native_yield_gate_counts_distinct_verified_targets_and_groups_separately(self):
        rows = [{'split': 'train', 'group_id': 'g', 'quality': 'unmapped_rule_risk_context',
                 'source_sha256': 's', 'finding_id': 'f', 'atomic_group_id': 'a'}] * 40
        report = native.summarize_native_yield(rows)
        self.assertFalse(report['training_authorized'])
        self.assertEqual(report['deployable']['train'], {'targets': 1, 'groups': 1})
        self.assertEqual(report['auxiliary']['train']['targets'], 0)

class NativeCollectionBoundaryTests(unittest.TestCase):
    def test_collection_cli_rejects_unbounded_workers_before_any_execution(self):
        try:
            from scripts.data import prepare_neural_native_data as prepare
        except ImportError:
            prepare = None
        self.assertIsNotNone(prepare, 'bounded native collection CLI is not implemented')
        args = prepare.parser().parse_args(['--workers','9'])
        with self.assertRaisesRegex(ValueError, 'workers'):
            prepare.validate_collection_budget(args)
        args = prepare.parser().parse_args([])
        self.assertEqual((args.workers, args.timeout), (8, 30))
        specs = prepare.tool_specs(ROOT, {'slither': {'version':'0.11.5'}, 'smartcheck': {'version':'2.0.1'}})
        self.assertEqual([s['tool'] for s in specs], ['slither','smartcheck'])
        self.assertFalse(any('mythril' in ' '.join(s['argv']).lower() for s in specs))

class NativeAtomicBindingTests(unittest.TestCase):
    def test_precise_native_geometry_matches_one_atomic_and_function_scope_is_not_gold(self):
        self.assertIsNotNone(native)
        groups = {'7': {'eligible': True, 'group_id':'a', 'boundary': {'start':10,'end':20}},
                  '8': {'eligible': True, 'group_id':'b', 'boundary': {'start':30,'end':40}}}
        aligned = {'files': {'a.sol': {'source':' '*50}}, 'coordinate_audit': {
            'precise': {'status':'mapped','file':'a.sol','ranges':[{'start':12,'end':15}]},
            'function': {'status':'mapped','file':'a.sol','ranges':[{'start':0,'end':50}]},
            'conflict': {'status':'conflict','file':'a.sol','ranges':[{'start':12,'end':15}]}}}
        self.assertEqual(native.report_atomic_groups('precise', aligned, groups), {'a'})
        self.assertEqual(native.report_atomic_groups('function', aligned, groups), set())
        self.assertEqual(native.report_atomic_groups('conflict', aligned, groups), set())

    def test_public_quote_rebinds_actual_compiler_geometry_and_rejects_function_accusation(self):
        from tests.collection.test_semantic_alignment import compiled
        from contract_evidence.collection.candidates import align_candidates
        from contract_evidence.collection.neural_candidates import _inventory, _query
        source = 'pragma solidity ^0.8.0; contract C { function f(uint a) external { a + 1; a + 2; } }'
        record = compiled(source, [], version="0.8.33")
        aligned = align_candidates(record); inv, _ = _inventory(aligned)
        target = next(n for n in inv['contract.sol']['nodes'] if n['public']['kind']=='BinaryOperation' and n['public']['code']=='a + 1')
        q = _query('contract.sol', target['binding']['function_ast_id'], inv['contract.sol']['nodes'], aligned,
                   {'max_nodes':24,'max_code_chars':6500},task='map_report',tool='public_annotation',rule_id='finding',description='',parent_ids=[],uncertainty='test')
        row = {'query':q,'target':{'swc_id':'SWC-101','ast_node_id':target['public']['ast_node_id']},
               'provenance': {'source_sha256':q['snapshot_id'],'finding_id':'f',
                  'annotation_anchor':{'method':'exact_unique_operation_quote','quoted_snippet':'a + 1','start_line':1,'end_line':1}}}
        result = native.bind_public_positive(row, source=source, index=aligned['files']['contract.sol']['index'], file_path='contract.sol')
        self.assertTrue(result['accepted'])
        self.assertEqual(result['positive']['target']['swc_id'],'SWC-101')
        row['provenance']['annotation_anchor']['method']='unique_attributed_function'
        self.assertEqual(native.bind_public_positive(row, source=source,index=aligned['files']['contract.sol']['index'],file_path='contract.sol')['reason'],'ambiguous_public_accusation')

class NativeSourceSupervisionTests(unittest.TestCase):
    def test_unreported_peer_stays_in_recall_denominator_and_never_becomes_negative(self):
        from tests.collection.test_semantic_alignment import compiled, report
        from contract_evidence.collection.candidates import align_candidates
        from contract_evidence.collection.neural_candidates import _inventory, _query
        source = 'pragma solidity ^0.8.0;\ncontract C { function f(uint a) external {\n a + 1;\n a + 2;\n} }'
        record = compiled(source, [report(source,'native',category='unknown',quote='a + 1',detector='test-only-rule')], version='0.8.33',tool_runs=[dict(id='run',tool='slither',status='ok')])
        aligned = align_candidates(record); inv,_ = _inventory(aligned)
        q = _query('contract.sol',None,inv['contract.sol']['nodes'],aligned,{'max_nodes':24,'max_code_chars':6500},task='map_report',tool='public_annotation',rule_id='f',description='',parent_ids=[],uncertainty='test')
        public = []
        for code,line in [('a + 1',3),('a + 2',4)]:
            ident = next(n['ast_node_id'] for n in q['allowed_nodes'] if n['code']==code)
            public.append({'query':q,'target':dict(swc_id='SWC-101',ast_node_id=ident),'provenance':{
                'source_sha256':q['snapshot_id'],'finding_id':code,
                'annotation_anchor':dict(method='exact_unique_operation_quote',quoted_snippet=code,start_line=line,end_line=line)}})
        result = native.build_source_supervision(record, public, split='validation', group_id='group')
        self.assertTrue(result['rows'])
        self.assertEqual(len(result['required_positive_targets']),2)
        self.assertTrue(all(p['finding_ids']==['a + 1'] for r in result['rows'] for p in r['positive_targets']))
        self.assertFalse(any('negative_targets' in r for r in result['rows']))
        self.assertTrue(all(r['quality']=='unmapped_rule_risk_context' for r in result['rows']))

class NativeSupervisionCheckpointTests(unittest.TestCase):
    def test_reusable_source_supervision_requires_identical_immutable_inputs_and_code(self):
        self.assertIsNotNone(native)
        checkpoint={'schema':'neural-native-source-supervision-v1','input_sha256':'input',
                    'implementation_sha256':'code','result':{'rows':[]}}
        self.assertEqual(native.validate_supervision_checkpoint(checkpoint,'input','code'), {'rows':[]})
        with self.assertRaisesRegex(ValueError,'input'):
            native.validate_supervision_checkpoint(checkpoint,'changed','code')
        with self.assertRaisesRegex(ValueError,'implementation'):
            native.validate_supervision_checkpoint(checkpoint,'input','changed')

class LegacyCompilerAssemblyTests(unittest.TestCase):
    def test_real_compiler_external_reference_named_src_cannot_crash_native_source_index(self):
        from tests.collection.test_semantic_alignment import compiled
        from contract_evidence.collection.candidates import align_candidates
        source='pragma solidity ^0.4.26; contract C { function f(bytes src) public pure returns(bytes) { assembly { let p := mload(src) } return src; } }'
        record=compiled(source,[])
        result=align_candidates(record)
        nodes=result['files']['contract.sol']['index']['ast_nodes']
        self.assertTrue(any(n['kind']=='InlineAssembly' for n in nodes))
        self.assertTrue(any(n['kind']=='Identifier' and source[n['start']:n['end']]=='src' for n in nodes))
        self.assertTrue(all(isinstance(n['src'],str) and 0<=n['start']<n['end']<=len(source) for n in nodes))
        self.assertTrue(any('Ignored invalid AST source range' in d for d in result['files']['contract.sol']['index']['diagnostics']))
        self.assertEqual(result['files']['contract.sol']['source'],source)
