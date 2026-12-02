import unittest
from contract_evidence.data import neural_anchor_corpus as corpus

SOURCE='pragma solidity ^0.8.0; contract C { function f(uint a) external { a + 1; a + 2; } }'

class NeuralAnchorCorpusTests(unittest.TestCase):
    def test_ambiguous_weak_function_annotation_is_skipped(self):
        nodes=[dict(id=i,kind='BinaryOperation',start=i,end=i+2,start_line=1,end_line=1,code='a + 1',function_ast_id=4,context_only=False) for i in (10,20)]
        self.assertEqual(corpus.select_targets(nodes,{'start_line':1,'end_line':1,'method':'unique_attributed_function'},'SWC-101'),[])

    def test_unlabelled_source_cannot_supply_null_control(self):
        self.assertFalse(corpus.is_explicit_zero({'count':None}))
        self.assertFalse(corpus.is_explicit_zero({}))
        self.assertTrue(corpus.is_explicit_zero({'count':0,'swc':'SWC-110'}))

    def test_grouping_propagates_elsa_ancestor_and_holdout(self):
        entries=[dict(source=SOURCE,project_keys=['repo:upstream/a'],provenance={}),
                 dict(source=SOURCE.replace('a + 2','a + 3'),project_keys=['repo:upstream/a'],provenance={'ancestor_excluded':True}),
                 dict(source=SOURCE.replace('C','Renamed'),project_keys=[],provenance={})]
        groups=corpus.group_sources(entries,exclusion_matches=lambda _:[],prior_holdouts={corpus.normalized_hash(SOURCE):'test'})
        self.assertTrue(all(r['excluded'] for r in groups))
        self.assertEqual(len({r['group_id'] for r in groups}),1)
        self.assertTrue(all(r['split']=='test' for r in groups))

    def test_whitelist_built_before_label_and_comments_are_hidden(self):
        nodes=[dict(id=7,kind='BinaryOperation',start=10,end=15,start_line=1,end_line=1,code='a + 1 /* SWC-101 */',function_ast_id=4,context_only=False)]
        queries=corpus.source_queries(SOURCE+' // ELSA annotation',nodes,snapshot_id='a'*64,scope_ast_id=4)
        self.assertEqual(queries[0]['allowed_nodes'][0]['ast_node_id'],7)
        self.assertNotIn('ELSA annotation',str(queries[0]['code']))
        self.assertNotIn('SWC-101 */',str(queries[0]['allowed_nodes']))
        self.assertEqual(queries[0]['description'],'')

    def test_weak_and_strong_provenance_and_bad_target(self):
        nodes=[dict(id=7,kind='BinaryOperation',start=10,end=15,start_line=1,end_line=1,code='a + 1',function_ast_id=4,context_only=False)]
        query=corpus.source_queries(SOURCE,nodes,snapshot_id='a'*64,scope_ast_id=4)[0]
        for quality in ('historical_swc_case','published_sft_candidate_annotation'):
            row=corpus.training_row(query,{'swc_id':'SWC-101','ast_node_id':7},{'label_quality':quality})
            self.assertEqual(row['provenance']['label_quality'],quality)
        with self.assertRaises(ValueError):corpus.training_row(query,{'swc_id':'SWC-101','ast_node_id':999},{})

class RealCompilerBoundaryTests(unittest.TestCase):
    def test_full_unchanged_source_ast_binding_and_no_stubs(self):
        import pathlib,tempfile
        compilers=corpus.compiler_inventory('.local-runtime/solcx')
        if not compilers:self.skipTest('no cached compiler')
        code='pragma solidity ^0.8.0; contract C { function plus(uint a) public pure returns(uint) { return a + 1; } }'
        with tempfile.TemporaryDirectory() as tmp:
            compiled,error=corpus.compile_source(code,compilers,tmp)
            self.assertIsNone(error)
            self.assertEqual(compiled['input']['sources']['contract.sol']['content'],code)
            nodes=corpus.ast_nodes(code,compiled['ast'],compiled['source_id'])
            target=corpus.select_targets(nodes,{'start_line':1,'end_line':1},'SWC-101')
            self.assertEqual(len(target),1)
            self.assertEqual(target[0]['code'],'a + 1')
            broken='pragma solidity ^0.8.0; contract C is MissingOriginal { function f() external {} }'
            compiled,error=corpus.compile_source(broken,compilers,tmp)
            self.assertIsNone(compiled)
            self.assertEqual(error,'compile_failed')

    def test_anonymous_renamed_clone_exclusion_propagates(self):
        entries=[dict(source=SOURCE,provenance={},project_keys=[]),dict(source=SOURCE.replace('C {','Other {').replace('uint a','uint b').replace('a +','b +'),provenance={},project_keys=[])]
        result=corpus.group_sources(entries,lambda s:[{'method':'ELSA transformed alias'}] if s==SOURCE else [])
        self.assertTrue(all(r['excluded'] for r in result))

class CorpusAssemblyTests(unittest.TestCase):
    def test_actual_compiler_rows_keep_source_labels_and_group_then_augment(self):
        import pathlib,tempfile,json
        compilers=corpus.compiler_inventory('.local-runtime/solcx')
        if not compilers:self.skipTest('no cached compiler')
        class Tokenizer:
            def apply_chat_template(self,messages,tokenize=True,add_generation_prompt=False,return_dict=False):
                text=''.join(m['role']+':'+m['content']+'\n' for m in messages)
                if add_generation_prompt:text+='assistant:'
                return list(text.encode())
        source='pragma solidity ^0.8.0; contract C { function plus(uint a) public pure returns(uint) { return a + 1; } }'
        entry=dict(source=source,anchors=[],category=None,labels=[dict(swc='SWC-101',count=1,lines=[1],description='Arithmetic test'),dict(swc='SWC-110',count=0,lines=[],description='Assertion test')],provenance=dict(label_quality='historical_swc_case',original_case='case.sol',source_file='private/dataset/case.sol'))
        with tempfile.TemporaryDirectory() as tmp:
            manifest=corpus.assemble([entry],[dict(group_id='group',excluded=False,split='train')],tmp,compilers,Tokenizer(),dict(kind='test'),100000)
            rows=list(map(json.loads,(pathlib.Path(tmp)/'train.jsonl').read_text().splitlines()))
            self.assertEqual(len(rows),3)
            self.assertEqual(len({r['provenance']['group_id'] for r in rows}),1)
            self.assertTrue(all(not r['provenance']['observed_three_tool_silence'] for r in rows))
            self.assertTrue(all('private/dataset' not in str(r['messages']) for r in rows))
            self.assertEqual(manifest['category_counts']['train']['paired_null'],1)
            self.assertFalse(manifest['training_ready'])
            for row in rows:
                self.assertEqual(row['query']['allowed_swc_ids'],list(corpus.ALLOWED_SWC_IDS))
                self.assertNotIn('SWC-',row['query']['rule_id'])

class SemanticAstTargetTests(unittest.TestCase):
    def test_arithmetic_target_excludes_comparison_parent(self):
        nodes=[dict(id=1,kind='BinaryOperation',operator='>',start=0,end=9,start_line=1,end_line=1,code='a > b + 1'),dict(id=2,kind='BinaryOperation',operator='+',start=4,end=9,start_line=1,end_line=1,code='b + 1')]
        selected=corpus.select_targets(nodes,{'start_line':1,'end_line':1},'SWC-101')
        self.assertEqual([n['id'] for n in selected],[2])

class PromptShortcutTests(unittest.TestCase):
    def test_multiline_annotation_comments_are_blanked_before_byte_slicing(self):
        source='/* début\nANNOTATION_SECRET SWC-107 */ contract C { function f() public { uint a = 1 + 2; } }'
        raw=source.encode();start=raw.index(b'1 + 2');node=dict(id=7,kind='BinaryOperation',start=start,end=start+5,start_line=2,end_line=2,code='1 + 2',function_ast_id=4,context_only=False)
        q=corpus.source_queries(source,[node],snapshot_id='a'*64)[0]
        self.assertNotIn('ANNOTATION_SECRET',q['code'])
        self.assertNotIn('SWC-107',q['code'])
        self.assertIn('1 + 2',q['code'])
        blank=corpus.blank_comment_bytes(raw)
        self.assertEqual(len(blank),len(raw))
        self.assertEqual(blank[start:start+5],b'1 + 2')

    def test_public_description_removes_fixed_safe_label_tags(self):
        self.assertEqual(corpus.mechanism_description('Arithmetic (fixed)'),corpus.mechanism_description('Arithmetic (vulnerable)'))

class PrimaryCompilerCacheTests(unittest.TestCase):
    def test_multisource_input_keeps_distinct_primary_ast_and_cache_binding(self):
        import pathlib,tempfile,json
        compilers=corpus.compiler_inventory('.local-runtime/solcx')
        if not compilers:self.skipTest('no cached compiler')
        first='pragma solidity ^0.8.0; contract A { function f(uint a) public pure returns(uint) { return a + 1; } }'
        second='pragma solidity ^0.8.0; contract B { function f(uint b) public pure returns(uint) { return b * 2; } }'
        sources={'first.sol':first,'second.sol':second}
        with tempfile.TemporaryDirectory() as tmp:
            a,error=corpus.compile_source(first,compilers,tmp,sources=sources,filename='first.sol')
            b,error=corpus.compile_source(second,compilers,tmp,sources=sources,filename='second.sol')
            self.assertIsNone(error)
            self.assertNotEqual(a['source_id'],b['source_id'])
            self.assertEqual(b['source_sha256'],corpus.sha256(second))
            self.assertEqual(b['ast']['absolutePath'],'second.sol')
            self.assertEqual(b['filename'],'second.sol')
            self.assertEqual(len(list(pathlib.Path(tmp).glob('*.json'))),2)
            target=corpus.select_targets(corpus.ast_nodes(second,b['ast'],b['source_id']),{'start_line':1,'end_line':1},'SWC-101')
            self.assertEqual([n['code'] for n in target],['b * 2'])
            artifact=next(p for p in pathlib.Path(tmp).glob('*.json') if json.loads(p.read_text())['filename']=='second.sol')
            invalid=json.loads(artifact.read_text());invalid['source_sha256']=corpus.sha256(first);artifact.write_text(json.dumps(invalid))
            with self.assertRaisesRegex(ValueError,'cache binding'):
                corpus.compile_source(second,compilers,tmp,sources=sources,filename='second.sol')

    def test_primary_argument_must_match_original_multisource_bytes(self):
        import tempfile
        compilers=corpus.compiler_inventory('.local-runtime/solcx')
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError,'primary source'):
                corpus.compile_source('contract Actual {}',compilers,tmp,sources={'contract.sol':'contract Other {}'})

class HistoricalMechanismInputTests(unittest.TestCase):
    def test_positive_and_zero_share_class_mechanism_title(self):
        import pathlib,tempfile,json
        compilers=corpus.compiler_inventory('.local-runtime/solcx')
        if not compilers:self.skipTest('no cached compiler')
        class Tokenizer:
            def apply_chat_template(self,messages,tokenize=True,add_generation_prompt=False,return_dict=False):
                text=''.join(m['role']+':'+m['content']+'\n' for m in messages)
                return list((text+('assistant:' if add_generation_prompt else '')).encode())
        entries=[]
        for count,description in [(1,'Assertion check'),(0,'Protection against change: it can never change state (fixed)')]:
            source='pragma solidity ^0.8.0; contract C { function f(uint a) public pure { assert('+('a > 0' if count else 'true')+'); } }'
            entries.append(dict(source=source,anchors=[],category=None,labels=[dict(swc='SWC-110',count=count,lines=[1] if count else [],description=description)],provenance=dict(label_quality='historical_swc_case',original_case=str(count)+'.sol')))
        with tempfile.TemporaryDirectory() as tmp:
            result=corpus.assemble(entries,[dict(group_id=str(i),excluded=False,split='train') for i in range(2)],tmp,compilers,Tokenizer(),dict(kind='test'),100000)
            rows=list(map(json.loads,(pathlib.Path(tmp)/'train.jsonl').read_text().splitlines()))
            proxy=[r for r in rows if r['query']['tool']=='public_annotation']
            self.assertEqual(len(proxy),2)
            self.assertEqual(proxy[0]['query']['description'],proxy[1]['query']['description'])
            self.assertEqual(result['compiler_binding_schema'],'primary-source-v2')
