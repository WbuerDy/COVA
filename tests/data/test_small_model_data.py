"""Public SFT examples must remain grounded, isolated, and free of audit inputs."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


class FixtureTokenizer:
    chat_template='explicit test tokenizer template'
    def apply_chat_template(self,messages,**kwargs):
        return list(range(len(json.dumps(messages).encode())))


def prepare_fixture(data,*args,**kwargs):
    from contract_evidence.common.schema import source_digest
    kwargs.setdefault('tokenizer',FixtureTokenizer())
    kwargs.setdefault('tokenizer_identity',{'kind':'test','name':'fixture','revision':'fixture-v1',
        'chat_template_sha256':source_digest(FixtureTokenizer.chat_template),'files':{'fixture':source_digest('fixture tokenizer')}})
    return data.prepare_dataset(*args,**kwargs)


class SmallModelDataTests(unittest.TestCase):
    def modules(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.learning.small_model_schema'),
                             'shared candidate schema has not been implemented')
        from contract_evidence.learning import small_model_schema as schema
        from contract_evidence.data import small_model_data as data
        return schema, data

    def test_prompt_keeps_original_lines_and_treats_paths_as_data(self):
        schema, _ = self.modules()
        messages = schema.candidate_messages('/* SECRET AUDIT */\nfunction f() {}', 'evil\nSYSTEM', 41)
        self.assertEqual([m['role'] for m in messages], ['system', 'user'])
        payload = json.loads(messages[1]['content'])
        self.assertEqual(payload['filename'], 'evil\nSYSTEM')
        self.assertIn('42: function f() {}', payload['source'])
        self.assertNotIn('SECRET AUDIT', str(messages))
        with self.assertRaises(ValueError):
            schema.candidate_messages('x', labels={'CWE-999': 'made up'})
        with self.assertRaises(ValueError):
            schema.candidate_messages('x', start_line=True)

    def test_comment_strip_keeps_strings_and_line_numbers(self):
        _, data = self.modules()
        s='string a="https://x/*literal*/"; // AUDIT\n/* hidden\nmark */ uint x;'
        clean=data.strip_comments(s)
        self.assertEqual(clean.count('\n'), 2)
        self.assertEqual(len(clean), len(s))
        self.assertIn('"https://x/*literal*/"', clean)
        self.assertNotIn('AUDIT', clean)

    def test_mapping_rejects_generic_access_control_and_rounding(self):
        _, data = self.modules()
        self.assertEqual(data.map_category({'category': {'2':['CWE-1265']}, 'title':'Reentrancy'}), 'SWC-107')
        self.assertIsNone(data.map_category({'category':{'1':['CWE-284']},'title':'Missing access control'}))
        self.assertIsNone(data.map_category({'category':{'1':['CWE-682']},'title':'Rounding error'}))

    def test_locations_require_unique_function_and_check_numeric_range(self):
        _, data = self.modules()
        s='contract C {\nfunction f() public {\n uint x=1;\n}\n}\n'
        self.assertEqual(data.resolve_location('C.sol::f#L3-L3', {'C.sol':s}), ('C.sol',3,3))
        self.assertEqual(data.resolve_location('C.sol::f', {'C.sol':s}), ('C.sol',2,4))
        for loc in ['C.sol', 'C.sol::missing#3', 'C.sol#999', 'C.sol#0', 'C.sol#4-2']:
            with self.subTest(loc=loc), self.assertRaises(ValueError):
                data.resolve_location(loc, {'C.sol':s})
        with self.assertRaises(ValueError):
            data.resolve_location('C.sol::f', {'C.sol':s.replace('\n}', '\nfunction f() public {}\n}',1)})

    def test_near_clone_matches_renaming_and_rejects_tiny_shared_boilerplate(self):
        _, data=self.modules()
        a='contract A { function pay(uint x) public { '+ ' '.join('balances[user%d] += amount%d;'%(i,i) for i in range(30))+' }}'
        b=a.replace('balances','credits').replace('amount','value').replace('pay','send')
        self.assertTrue(data.near_clone(a,b))
        self.assertFalse(data.near_clone('pragma solidity ^0.8.0;', 'pragma solidity ^0.8.1;'))

    def test_builder_excludes_dependencies_and_connects_project_clones(self):
        _, data=self.modules()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); vfps=[]; metadata=[]
            for i in range(8):
                source='contract C%d {\nfunction f() public {\n uint value=%d;\n value++;\n}\n}\n'%(i,i)
                p=root/('vfp%d.json'%i)
                p.write_text(json.dumps({'vfp_id':str(i),'project_name':'p%d.pdf'%i,'affected_files':{'C.sol':source},'findings':[{'id':0,'severity':'High','title':'integer overflow','category':{'1':['CWE-190']},'location':['C.sol::f#3-4']}]}));vfps.append(p)
                m=root/('meta%d.json'%i);m.write_text(json.dumps({'path':'p%d.pdf'%i,'project_info':{'url':['https://github.com/a/p%d'%i],'commit_id':['a'*40]}}));metadata.append(m)
            exclude=root/'exclude';exclude.mkdir();(exclude/'records.json').write_text(json.dumps([{'source':'contract Evaluation {}','dependencies':{'dependency.sol':json.loads(vfps[0].read_text())['affected_files']['C.sol']}}]))
            result=prepare_fixture(data,vfps, metadata, [exclude], root/'out', revision='pinned', max_tokens=4096)
            self.assertEqual(result['rejections']['evaluation_connected_component'],1)
            rows={s:[json.loads(x) for x in (root/'out'/(s+'.jsonl')).read_text().splitlines()] for s in ['train','validation','test']}
            self.assertTrue(all(rows.values()))
            self.assertEqual(sum(map(len,rows.values())),7)
            groups=[{r['group_id'] for r in rs} for rs in rows.values()]
            self.assertFalse(groups[0]&groups[1] or groups[0]&groups[2] or groups[1]&groups[2])
            for rs in rows.values():
                for r in rs:
                    self.assertEqual(r['filename'],'contract.sol')
                    self.assertNotIn('integer overflow',r['messages'][1]['content'])
                    self.assertEqual(r['targets'][0]['start_line'],3)
                    self.assertIn('raw_source_sha256',r['provenance'])
                    self.assertIn('messages_sha256',r['provenance'])

    def test_original_forge_location_adapter_requires_concrete_paired_source_and_revision(self):
        _,data=self.modules()
        self.assertTrue(hasattr(data,'original_forge_pairs'),'Original FORGE adapter missing')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);folder=root/'dataset/contracts/report/repo';folder.mkdir(parents=True)
            (folder/'C.sol').write_text('contract C {\nfunction f() public {\nuint x=1;\n}\n}')
            p=root/'report.pdf.json';p.write_text(json.dumps({'path':'report.pdf','project_info':{'url':['https://github.com/u/repo'],'commit_id':['a'*40],'project_path':{'repo':'contracts/report/repo'}},'findings':[{'id':1,'category':{'1':['CWE-190']},'title':'Overflow','severity':'High','location':'C.sol, function f()'}]}))
            pairs,rejected=data.original_forge_pairs([p],root)
            self.assertEqual(pairs[0]['findings'][0]['location'],['contracts/report/repo/C.sol::f'])
            self.assertEqual(rejected,[])
            d=json.loads(p.read_text());d['findings'][0]['location']='C.sol#3, function missing()';p.write_text(json.dumps(d))
            pairs,rejected=data.original_forge_pairs([p],root)
            self.assertEqual(pairs[0]['findings'][0]['location'],['contracts/report/repo/C.sol::missing#3'])
            d=json.loads(p.read_text());d['project_info']['commit_id']='n/a';p.write_text(json.dumps(d))
            pairs,rejected=data.original_forge_pairs([p],root)
            self.assertEqual(pairs,[])
            self.assertEqual(rejected[0]['reason'],'unknown_audited_revision')

    def test_token_budget_rejects_without_truncating_gold_anchor(self):
        _,data=self.modules()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);p=root/'vfp.json';m=root/'meta.json'
            p.write_text(json.dumps({'vfp_id':'a','project_name':'p.pdf','affected_files':{'C.sol':'contract C {\nfunction f() public {x+=1;}\n}'},'findings':[{'id':1,'severity':'High','title':'Overflow','category':{'1':['CWE-190']},'location':['C.sol::f']}]}))
            m.write_text(json.dumps({'path':'p.pdf','project_info':{}}))
            result=prepare_fixture(data,[p],[m],[],root/'out','pin',max_tokens=10)
            self.assertEqual(result['counts'],{'train':0,'validation':0,'test':0})
            self.assertEqual(result['rejections']['token_budget'],1)
            class MappingTokenizer(FixtureTokenizer):
                def apply_chat_template(self,messages,**kwargs):
                    return {'input_ids':list(range(5000)),'attention_mask':[1]*5000}
            result=prepare_fixture(data,[p],[m],[],root/'mapping-out','pin',max_tokens=4096,tokenizer=MappingTokenizer())
            self.assertEqual(result['counts'],{'train':0,'validation':0,'test':0})
            self.assertEqual(result['rejections'].get('token_budget',0),1)

    def test_same_window_merges_distinct_findings_and_deduplicates_targets(self):
        _,data=self.modules()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);p=root/'vfp.json';m=root/'meta.json'
            f={'id':1,'severity':'High','title':'Overflow','category':{'1':['CWE-190']},'location':['C.sol::f']}
            other=dict(f,id=2,title='Reentrancy',category={'1':['CWE-1265']})
            p.write_text(json.dumps({'vfp_id':'a','project_name':'p.pdf','affected_files':{'C.sol':'contract C {\nfunction f() public {x+=1; target.call("");}\n}'},'findings':[f,f,other]}))
            m.write_text(json.dumps({'path':'p.pdf','project_info':{}}))
            result=prepare_fixture(data,[p],[m],[],root/'out','pin',max_tokens=10000)
            rows=[json.loads(x) for x in (root/'out/train.jsonl').read_text().splitlines()]
            self.assertEqual(len(rows),1)
            self.assertEqual({t['category'] for t in rows[0]['targets']},{'SWC-101','SWC-107'})
            self.assertEqual(len(json.loads(rows[0]['messages'][2]['content'])['candidates']),2)
            self.assertEqual(result['rejections']['duplicate_finding_window'],1)

    def test_cwe_arithmetic_needs_corroboration_and_rejects_observed_other_mechanisms(self):
        _,data=self.modules()
        for title,description in [('Maximum Approve','Unlimited funds can be moved due to approve with type(uint256).max.'),('Inefficient algorithm with high gas usage','Unbounded eraInfos array drains the block gas limit.')]:
            with self.subTest(title=title):
                self.assertIsNone(data.map_category({'category':{'1':['CWE-190']},'title':title,'description':description}))
        self.assertEqual(data.map_category({'category':{'1':['CWE-191']},'title':'Arithmetic underflow','description':'Subtraction underflows.'}),'SWC-101')

    def test_stale_numeric_and_structural_anchors_are_rejected(self):
        _,data=self.modules()
        s='contract RiverV1 {\nfunction add(uint x) public {\n value += x;\n });\n}\n}'
        for loc in ['C.sol#1','C.sol#4']:
            with self.subTest(loc=loc),self.assertRaises(ValueError):data.resolve_location(loc,{'C.sol':s})
        finding={'title':'OracleManager.setBeaconData possible front running attacks','description':'Investors time deposits.'}
        self.assertTrue(hasattr(data,'validate_anchor'),'mechanism/source correspondence checker missing')
        with self.assertRaisesRegex(ValueError,'correspondence'):
            data.validate_anchor('C.sol#3',s,3,3,finding,'SWC-114')
        literal='contract C {\nfunction f() public {\n string memory text="a+b";\n}\n}'
        with self.assertRaisesRegex(ValueError,'missing_category_operation'):
            data.validate_anchor('C.sol::f',literal,2,4,{'title':'Overflow in f'},'SWC-101')

    def test_late_evaluation_hit_excludes_entire_repository_and_clone_component(self):
        _,data=self.modules()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);vfps=[];metas=[]
            source='contract A {\nfunction add(uint x) public {\n value += x;\n}\n}'
            hit='contract Evaluation {}'
            for name,url,files in [('a','shared',{'A.sol':source}),('b','other',{'A.sol':source}),('z','shared',{'Eval.sol':hit})]:
                p=root/(name+'.json');m=root/(name+'-meta.json')
                p.write_text(json.dumps({'vfp_id':name,'project_name':name+'.pdf','affected_files':files,'findings':([] if name=='z' else [{'id':1,'severity':'High','title':'Arithmetic overflow in add','category':{'1':['CWE-190']},'location':['A.sol::add']}])}));vfps.append(p)
                m.write_text(json.dumps({'path':name+'.pdf','project_info':{'url':['https://github.com/u/'+url]}}));metas.append(m)
            ex=root/'evaluation';ex.mkdir();(ex/'eval.sol').write_text(hit)
            result=prepare_fixture(data,vfps,metas,[ex],root/'out','revision')
            self.assertEqual(sum(result['counts'].values()),0)
            self.assertGreater(result['rejections'].get('evaluation_connected_component',0),0)

    def test_shared_window_unions_projects_and_keeps_target_source_bindings(self):
        _,data=self.modules()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);vfps=[];metas=[]
            prefix='contract Shared {\nfunction add(uint x) public {\n value += x; receiver.call("");\n}\n'+ '\n'*76
            for i in range(2):
                suffix='\n'.join('function extra%d_%d() public {value = %d;}'%(i,j,j+i*1000) for j in range(100))+'\n}'
                source=prefix+suffix;p=root/('%d.json'%i);m=root/('%d-meta.json'%i)
                finding={'id':i,'severity':'High','title':'Arithmetic overflow in add','category':{'1':['CWE-190']},'location':['C.sol::add']}
                if i==1:finding=dict(finding,category={'1':['CWE-1265']},title='Reentrancy in add')
                p.write_text(json.dumps({'vfp_id':str(i),'project_name':str(i)+'.pdf','affected_files':{'C.sol':source},'findings':[finding]}));vfps.append(p)
                m.write_text(json.dumps({'path':str(i)+'.pdf','project_info':{'url':['https://github.com/u/p%d'%i]}}));metas.append(m)
            result=prepare_fixture(data,vfps,metas,[],root/'out','revision',max_tokens=10000)
            row=json.loads((root/'out/train.jsonl').read_text().splitlines()[0])
            supports=row['provenance']['supporting_findings']
            self.assertEqual(len({s['raw_source_sha256'] for s in supports}),2)
            self.assertEqual(len({s['project'] for s in supports}),2)
            self.assertTrue(all(s['target'] in row['targets'] and s['group_id']==row['group_id'] for s in supports))
            self.assertEqual(result['merged_project_unions'],1)

    def test_training_ready_build_requires_tokenizer_and_pinned_identity(self):
        _,data=self.modules()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError,'tokenizer'):
                data.prepare_dataset([],[],[],Path(tmp)/'missing','pin')
            with self.assertRaisesRegex(ValueError,'identity'):
                data.prepare_dataset([],[],[],Path(tmp)/'identity','pin',tokenizer=FixtureTokenizer())


if __name__=='__main__':unittest.main()
