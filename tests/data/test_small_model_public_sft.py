"""Breaks caught: ungrounded annotation, clone leakage, and silent row inflation."""
import importlib
import json
import tempfile
import unittest
from pathlib import Path

from contract_evidence.common.schema import source_digest


class Tokenizer:
    chat_template = 'test chat'
    def apply_chat_template(self, messages, **kwargs):
        return range(len(json.dumps(messages)) // 8)


def module():
    try:
        return importlib.import_module('contract_evidence.data.small_model_public_sft')
    except ModuleNotFoundError:
        raise AssertionError('Supplemental public SFT adapter is missing')


def fixture_source(name='Vault', value=1):
    return ('contract '+name+' {\nfunction withdraw() public {\n'
            '    balances[msg.sender] -= '+str(value)+';\n'
            '    msg.sender.call.value(balances[msg.sender])();\n}\n}\n')


class PublicSFTTests(unittest.TestCase):
    def test_exact_operation_quote_is_located_without_copying_explanation(self):
        anchors = module().extract_anchors(fixture_source(),
            '1. Reentrancy occurs at `msg.sender.call.value(balances[msg.sender])();`.', 'SWC-107')
        self.assertEqual([(a['start_line'], a['end_line'], a['method']) for a in anchors],
                         [(4, 4, 'exact_unique_operation_quote')])

    def test_identifier_comment_literal_ambiguous_and_negated_anchors_are_rejected(self):
        m = module()
        code = fixture_source()
        cases = [
            (code, '1. Vulnerable due to `balances`.'),
            (code, '1. The `withdraw` function is not vulnerable to reentrancy.'),
            (code, '1. The withdraw function does not make external calls and is not directly vulnerable.'),
            (code, '1. If withdraw made external calls it could be vulnerable to reentrancy.'),
            (code + '// evil.call();\n', '1. Reentrancy at `evil.call();`.'),
            (code.replace('    balances', '    string s="evil.call();";\n    balances'), '1. Reentrancy at `evil.call();`.'),
            (code.replace('    msg.sender.call', '    msg.sender.call.value(balances[msg.sender])();\n    msg.sender.call'),
             '1. Reentrancy at `msg.sender.call.value(balances[msg.sender])();`.'),
            (code, '1. Reentrancy is possible elsewhere; the withdraw function is merely mentioned.'),
            (code, '1. The withdraw function uses an external call. However, the withdraw function is not vulnerable to reentrancy.'),
            (code, '0. The withdraw function is safe.'),
        ]
        for source, explanation in cases:
            with self.subTest(explanation=explanation):
                self.assertEqual(m.extract_anchors(source, explanation, 'SWC-107'), [])

    def test_only_attributed_unique_function_with_category_operation_is_located(self):
        m = module()
        anchors = m.extract_anchors(fixture_source(),
            '1. Reentrancy is possible in the withdraw function due to its external call.', 'SWC-107')
        self.assertEqual([(a['start_line'], a['end_line']) for a in anchors], [(2, 5)])
        self.assertEqual(m.extract_anchors(fixture_source(),
            '1. There is a reentrancy vulnerability. The withdraw function exists.', 'SWC-107'), [])
        self.assertEqual(m.extract_anchors(fixture_source(),
            '1. Integer overflow occurs in the withdraw function.', 'SWC-116'), [])

    def test_assembler_aggregates_targets_caps_sources_and_excludes_whole_connected_groups(self):
        m = module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            entries = []
            for i in range(12):
                source = fixture_source('Vault'+str(i), i+1)
                entries.append({'source': source, 'category': 'SWC-107',
                    'anchors': [{'start_line':4,'end_line':4,'method':'exact_unique_operation_quote'}],
                    'provenance': {'annotation_source_type':'published_sft_candidate_annotation',
                       'source_file':'synthetic.json','row_index':i,'source_file_sha256':'fixture',
                       'corpus_revision':'fixture','original_explanation':'private rationale',
                       'project_provenance':'unknown'}})
            # Exact source supports aggregate; a single source cannot inflate row count.
            entries.append(dict(entries[0],category='SWC-101',
                anchors=[{'start_line':3,'end_line':3,'method':'exact_unique_operation_quote'}]))
            # Known project connection must propagate a late evaluation hit.
            entries[1]['project_key'] = entries[2]['project_key'] = 'repo:connected/project'
            entries[2]['anchors'] = []
            excluded = root/'eval'; excluded.mkdir()
            (excluded/'known.sol').write_text(entries[2]['source'])
            identity={'kind':'test','revision':'fixture','files':{'fixture':'hash'},
                      'chat_template_sha256':source_digest(Tokenizer.chat_template)}
            result=m.assemble_corpus(entries, [], [excluded], root/'out', Tokenizer(), identity, train_cap=5)
            rows=[json.loads(s) for p in (root/'out').glob('*.jsonl') if p.stem in ('train','validation','test') for s in p.read_text().splitlines()]
            self.assertTrue(rows)
            self.assertLessEqual(result['counts']['train'],5)
            self.assertFalse(any(r['provenance']['raw_source_sha256'] in
                {source_digest(entries[1]['source']),source_digest(entries[2]['source'])} for r in rows))
            combined=next(r for r in rows if r['provenance']['raw_source_sha256']==source_digest(entries[0]['source']))
            self.assertEqual({t['category'] for t in combined['targets']},{'SWC-101','SWC-107'})
            self.assertNotIn('private rationale', str(combined['messages']))
            self.assertEqual(len({r['group_id'] for r in rows}),len(rows))
            split_groups=[]
            for name in ('train','validation','test'):
                split_groups.append({json.loads(s)['group_id'] for s in (root/'out'/f'{name}.jsonl').read_text().splitlines()})
            self.assertFalse(split_groups[0]&split_groups[1] or split_groups[0]&split_groups[2] or split_groups[1]&split_groups[2])
            with self.assertRaises(ValueError):
                m.assemble_corpus(entries, [], [], root/'out', Tokenizer(), identity)

    def test_renamed_same_finding_is_deduplicated_even_for_short_sources(self):
        m=module()
        a=fixture_source(); b=a.replace('Vault','Other').replace('balances','credit')
        entries=[{'source':s,'category':'SWC-107',
                 'anchors':[{'start_line':4,'end_line':4,'method':'exact_unique_operation_quote'}],
                 'provenance':{'annotation_source_type':'published_sft_candidate_annotation',
                    'source_file':'fixture','row_index':i,'source_file_sha256':'hash','corpus_revision':'rev',
                    'original_explanation':'explanation','project_provenance':'unknown'}} for i,s in enumerate([a,b])]
        with tempfile.TemporaryDirectory() as tmp:
            identity={'kind':'test','revision':'fixture','files':{'fixture':'hash'},'chat_template_sha256':source_digest(Tokenizer.chat_template)}
            result=m.assemble_corpus(entries, [], [], Path(tmp)/'out', Tokenizer(),identity)
            self.assertEqual(sum(result['counts'].values()),1)
            self.assertEqual(result['rejections']['redundant_renamed_finding_window'],1)

class ReentrancyInvocationTests(unittest.TestCase):
    def test_member_properties_are_not_external_calls_in_quote_or_function_fallback(self):
        properties=['txn.executed = true;', 'uint price = market.buyPrice;', 'uint fee = pool.swapFee;',
                    'receiver.call;', 'receiver.send;', 'receiver.transfer;', 'token.safeTransferFlag = true;',
                    'token.transferFrom;', 'vault.withdraw;', 'token.mint;', 'token.burn;',
                    'vault.deposit;', 'token.approve;', 'market.sellPrice;', 'vault.redeemValue;',
                    'market.exchangeRate;', 'receiver.delegatecall;', 'receiver.staticcall;',
                    'receiver.call.value(amount);', 'receiver.call.gas(limit);']
        for statement in properties:
            code='contract Vault {\nfunction withdraw() public {\n    '+statement+'\n}\n}'
            for explanation in ['1. Reentrancy occurs at `'+statement+'`.',
                                '1. Reentrancy is possible in the withdraw function due to its external call.']:
                with self.subTest(statement=statement,explanation=explanation):
                    self.assertEqual(module().extract_anchors(code,explanation,'SWC-107'),[])

    def test_legacy_modern_and_direct_invocations_remain_grounded(self):
        calls=['receiver.call.value(amount)();', 'receiver.call.gas(limit)(payload);',
               'receiver.call.value(amount).gas(limit)(payload);', 'receiver.call.gas(limit).value(amount)(payload);',
               'receiver.call.value(balance.add(amount))();', 'receiver.call{value: amount}(payload);',
               'receiver.call{gas: limit, value: amount}(payload);', 'receiver.call(payload);',
               'receiver.transfer(amount);', 'receiver.send(amount);', 'receiver.delegatecall(payload);',
               'receiver.staticcall(payload);', 'token.safeTransferFrom(from, to, amount);',
               'market.buyTokens(amount);', 'market.sellTokens(amount);', 'router.swapExactTokens(amount);',
               'router.exchange(amount);', 'vault.redeem(amount);', 'token.approve(spender, amount);',
               'wallet.executeTransaction(id);', 'vault.withdraw(amount);', 'token.mint(to, amount);',
               'token.burn(amount);', 'vault.deposit(amount);', '_safeMint(to, id);', '_safeTransfer(to, amount);']
        for statement in calls:
            code='contract Vault {\nfunction withdraw() public {\n    '+statement+'\n}\n}'
            with self.subTest(statement=statement):
                anchors=module().extract_anchors(code,'1. Reentrancy occurs at `'+statement+'`.','SWC-107')
                self.assertEqual([(a['start_line'],a['end_line'],a['method']) for a in anchors],[(3,3,'exact_unique_operation_quote')])
                fallback=module().extract_anchors(code,'1. Reentrancy is possible in the withdraw function due to its external call.','SWC-107')
                self.assertEqual([(a['start_line'],a['end_line'],a['method']) for a in fallback],[(2,4,'unique_attributed_function')])

class PriorHoldoutTests(unittest.TestCase):
    def test_prior_holdout_source_keeps_entire_current_component_out_of_train(self):
        from contract_evidence.data.small_model_data import normalized_hash
        entries=[{'source':fixture_source(value=i),'category':'SWC-107',
            'anchors':[{'start_line':4,'end_line':4,'method':'exact_unique_operation_quote'}],
            'project_key':'repo:shared/component','provenance':{'annotation_source_type':'published_sft_candidate_annotation'}} for i in (11,22)]
        with tempfile.TemporaryDirectory() as tmp:
            identity={'kind':'test','revision':'fixture','files':{'fixture':'hash'},'chat_template_sha256':source_digest(Tokenizer.chat_template)}
            try: result=module().assemble_corpus(entries, [], [], Path(tmp)/'out', Tokenizer(),identity,
                    prior_holdout_source_splits={normalized_hash(entries[0]['source']):'validation'})
            except TypeError:self.fail('Corrected-corpus assembly cannot preserve a prior holdout component')
            self.assertEqual(result['counts'],{'train':0,'validation':2,'test':0})

class NearDuplicateTests(unittest.TestCase):
    def test_near_identical_windows_with_same_finding_do_not_inflate_counts(self):
        m=module()
        body='\n'.join('uint field%d=%d;'%(i,i) for i in range(35))
        a=fixture_source().replace('contract Vault {','contract Vault {\n'+body)
        b=a.replace('field0=0','field0=999')
        entries=[{'source':s,'category':'SWC-107',
                 'anchors':[{'start_line':39,'end_line':39,'method':'exact_unique_operation_quote'}],
                 'provenance':{'annotation_source_type':'published_sft_candidate_annotation',
                    'source_file':'fixture','row_index':i,'source_file_sha256':'hash','corpus_revision':'rev'}} for i,s in enumerate([a,b])]
        with tempfile.TemporaryDirectory() as tmp:
            identity={'kind':'test','revision':'fixture','files':{'fixture':'hash'},'chat_template_sha256':source_digest(Tokenizer.chat_template)}
            result=m.assemble_corpus(entries, [], [], Path(tmp)/'out', Tokenizer(),identity)
            self.assertEqual(sum(result['counts'].values()),1)
            self.assertEqual(result['rejections']['redundant_near_clone_finding_window'],1)

class WindowGroupingTests(unittest.TestCase):
    def test_near_clone_visible_windows_join_groups_before_split_even_with_different_findings(self):
        m=module()
        prefix=fixture_source().replace('contract Vault {','contract Vault {\n'+'\n'.join('uint v%d=%d;'%(i,i) for i in range(50)))
        prefix=prefix[:-2]+'\n'.join('uint extra%d=%d;'%(i,i) for i in range(30))+'\n}\n'
        tail_a='\n'.join('function aa%d() public { bytes32 value=keccak256(abi.encode(%d)); }'%(i,i) for i in range(200))
        tail_b='\n'.join('function bb%d() public { assembly { mstore(%d, sload(%d)) } }'%(i,i,i+1) for i in range(200))
        a=prefix+tail_a; b=prefix.replace('v0=0','v0=999')+tail_b
        entries=[{'source':raw,'category':cat,'anchors':[{'start_line':line,'end_line':line,'method':'exact_unique_operation_quote'}],
            'provenance':{'annotation_source_type':'published_sft_candidate_annotation'}}
            for raw,cat,line in [(a,'SWC-107',54),(b,'SWC-101',53)]]
        with tempfile.TemporaryDirectory() as tmp:
            identity={'kind':'test','revision':'fixture','files':{'fixture':'hash'},'chat_template_sha256':source_digest(Tokenizer.chat_template)}
            result=m.assemble_corpus(entries, [], [], Path(tmp)/'out', Tokenizer(),identity)
            rows=[json.loads(line) for name in ('train','validation','test') for line in (Path(tmp)/'out'/(name+'.jsonl')).read_text().splitlines()]
            self.assertEqual(len(rows),2)
            self.assertEqual(len({r['group_id'] for r in rows}),1)
            evaluation=Path(tmp)/'eval';evaluation.mkdir();(evaluation/'different_full_source.sol').write_text(b)
            result=m.assemble_corpus(entries[:1], [], [evaluation], Path(tmp)/'excluded', Tokenizer(),identity)
            self.assertEqual(sum(result['counts'].values()),0)

class AdapterBindingTests(unittest.TestCase):
    def test_forge_unlabelled_paired_file_participates_in_project_exclusion(self):
        m=module()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); pilot=root/'pilot';pilot.mkdir()
            raw=fixture_source(); dependency='contract Dependency { function other() public { uint y=77; } }'
            vfp=root/'vfp.json';vfp.write_text(json.dumps({'project_name':'Known','affected_files':{'Vault.sol':raw,'Dependency.sol':dependency}}))
            support={'vfp_path':str(vfp),'vfp_sha256':source_digest(vfp.read_text()),
                'original_filename':'Vault.sol','raw_source_sha256':source_digest(raw),'normalized_source_sha256':'placeholder',
                'group_id':'known-pilot-group','project':'Known','project_info':{'url':['https://github.com/owner/project']},
                'target':{'category':'SWC-107','start_line':4,'end_line':4},'anchor_validation':{'function':'withdraw'}}
            (pilot/'train.jsonl').write_text(json.dumps({'provenance':{'supporting_findings':[support]}})+'\n')
            for name in ('validation','test'):(pilot/(name+'.jsonl')).write_text('')
            try:entries=m.forge_entries(pilot,graph_vfp_paths=[vfp])
            except TypeError: self.fail('FORGE adapter cannot recover unlabelled paired source graph')
            dependency_entries=[e for e in entries if e['source']==dependency]
            self.assertEqual(len(dependency_entries),1)
            self.assertEqual(dependency_entries[0]['anchors'],[])
            self.assertEqual(dependency_entries[0]['project_key'],'forge-component:known-pilot-group')

if __name__=='__main__':unittest.main()
