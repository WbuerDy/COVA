"""Synthetic source/AST controls for the opt-in principal/effect review."""
import unittest

from contract_evidence.collection.general_authority_review import general_authority_sites
from tests.support.solidity_review import compile_review_context


class GeneralAuthorityTests(unittest.TestCase):
    def check_body(self, body, extra=''):
        source = '''contract Ledger {
            mapping(address => uint256) quotas;
            mapping(address => bool) staff;
            mapping(address => mapping(address => bool)) delegates;
            address admin;
        ''' + extra + '''
            function applyChange(address subject,address other,uint amount) external {
        ''' + body + '} }'
        index, ctx = compile_review_context(source)
        rows = general_authority_sites(index, ctx, 'example.sol')
        for row in rows:
            self.assertEqual((row['family'],row['category'],row['static_vote']), ('access_control','access_control',False))
            for p in [row, *row['related_evidence']]:
                self.assertEqual(index['source'][p['start']:p['end']], p['quote'])
                self.assertEqual(ctx['nodes'][p['ast_id']]['start'], p['start'])
                self.assertEqual(ctx['compilation_id'], p['compilation_id'])
        return [(row['rule'],row['quote'],{p['role']:p['quote'] for p in row['related_evidence']}) for row in rows
                if row.get('admission_eligible', True)]

    def test_missing_identity_and_different_authenticated_principal(self):
        self.assertEqual(self.check_body('quotas[subject] -= amount;')[0][:2],('missing_auth','quotas[subject] -= amount'))
        rows=self.check_body('require(other == msg.sender); quotas[subject] -= amount;')
        self.assertEqual(rows[0][:2],('subject_mismatch','quotas[subject] -= amount'))
        self.assertEqual(rows[0][2]['checked_principal'],'other == msg.sender')
        self.assertEqual(rows[0][2]['affected_principal'],'subject')

    def test_global_delegate_or_exact_principal_and_self_effect_abstain(self):
        for guard in ['require(admin == msg.sender);','require(staff[msg.sender]);',
                      'require(delegates[subject][msg.sender]);','require(subject == msg.sender);',
                      'require(other == msg.sender); require(other == subject);',
                      'address aliasOf = subject; require(aliasOf == msg.sender);',
                      'if (subject != msg.sender) revert();']:
            with self.subTest(guard=guard):
                self.assertEqual(self.check_body(guard+' quotas[subject] -= amount;'),[])
        for effect in ['quotas[msg.sender] -= amount;', 'quotas[subject] += amount;', 'quotas[subject] = amount;']:
            with self.subTest(effect=effect):
                self.assertEqual(self.check_body(effect),[])
        self.assertEqual(self.check_body('require(delegates[other][msg.sender]); delete quotas[subject];')[0][0],
                         'subject_mismatch')

    def test_one_hop_substitution_and_branch_scope(self):
        helper='function adjust(address who, uint n) private { quotas[who] -= n; }'
        rows=self.check_body('address selected=subject; if (other==msg.sender) { adjust(selected,amount); }',helper)
        self.assertEqual(rows[0][:2],('subject_mismatch','quotas[who] -= n'))
        self.assertEqual(rows[0][2]['abi_to_helper_call'],'adjust(selected,amount)')
        self.assertEqual(self.check_body('if (subject==msg.sender) { adjust(subject,amount); }',helper),[])
        guarded=helper.replace('quotas[who]', 'require(who==msg.sender); quotas[who]')
        self.assertEqual(self.check_body('adjust(subject,amount);',guarded),[])

    def test_modifier_argument_and_opaque_policy(self):
        source='''contract Registry { mapping(address=>uint) quotas;
          modifier scoped(address who) { require(msg.sender==who); _; }
          function edit(address subject,address other) external scoped(other) { --quotas[subject]; }
          function ok(address subject) external scoped(subject) { --quotas[subject]; }
        }'''
        idx,ctx=compile_review_context(source)
        rows=general_authority_sites(idx,ctx,'example.sol')
        self.assertEqual([(ctx['raw'][r['entry_ast_id']]['name'],r['rule']) for r in rows],[('edit','subject_mismatch')])
        opaque='function permits(address a) internal view virtual returns(bool) {return staff[a];}'
        self.assertEqual(self.check_body('require(permits(subject)); quotas[subject] -= amount;',opaque),[])
        self.assertEqual(self.check_body('subject=other; quotas[subject] -= amount;'),[])

    def test_checked_signature_identity_and_unused_return(self):
        rec='ecrecover(bytes32(amount), 27, bytes32(0), bytes32(0))'
        self.assertEqual(self.check_body('address signer='+rec+'; require(signer==subject); delete quotas[subject];'),[])
        self.assertEqual(self.check_body('address signer='+rec+'; require(signer==other); delete quotas[subject];')[0][0],
                         'subject_mismatch')
        self.assertEqual(self.check_body(rec+'; delete quotas[subject];')[0][0],'missing_auth')

    def test_only_privilege_storage_with_a_real_consumer_and_foreign_context_rejected(self):
        source='''contract Record { mapping(address=>bool) permitted; mapping(address=>bool) painted; uint shared;
          function enter() external { require(permitted[msg.sender]); shared=2; }
          function edit(address who) external { permitted[who]=true; }
          function paint(address who) external { painted[who]=true; }
        }'''
        idx,ctx=compile_review_context(source)
        rows=general_authority_sites(idx,ctx,'example.sol')
        self.assertEqual([(r['rule'],r['quote']) for r in rows],[('missing_auth','permitted[who]=true')])
        self.assertIn('permitted[msg.sender]',{p['quote'] for p in rows[0]['related_evidence']})
        oth,foreign=compile_review_context(source.replace('Record','Another'))
        with self.assertRaises(ValueError):
            general_authority_sites(idx,foreign,'example.sol')

    def test_shared_numeric_configuration_and_actual_authority_slot(self):
        source='''contract Config {
          uint limit; uint sink; uint diagnostic; bool running; address steward;
          function change(uint n) external { require(n>0); require(running); limit=n; }
          function guarded(uint n) external { require(msg.sender==steward); limit=n; }
          function take(uint x) external { sink+=limit*x; }
          function nominate(address replacement) external { steward=replacement; }
          function log(uint n) external {diagnostic=n;}
        }'''
        index,ctx=compile_review_context(source)
        rows=general_authority_sites(index,ctx,'example.sol')
        found={(ctx['raw'][r['entry_ast_id']]['name'],r['quote']) for r in rows}
        self.assertEqual(found,{('change','limit=n'),('nominate','steward=replacement')})
        self.assertTrue(all(len(r['related_evidence'])>=2 for r in rows))

    def test_numeric_guard_is_distinct_from_per_caller_limit(self):
        self.assertEqual(self.check_body('require(amount>0); quotas[subject]-=amount;')[0][0],'missing_auth')
        self.assertEqual(self.check_body('require(quotas[msg.sender]>=amount); quotas[subject]-=amount;'),[])

    def test_typed_asset_source_principal_and_global_outflow(self):
        source='''interface Asset {function balanceOf(address a) external view returns(uint);
          function transferFrom(address from,address to,uint amount) external returns(bool);
          function transfer(address to,uint amount) external returns(bool);}
        contract Custody { Asset asset; address steward;
          function change(address from,address to,uint n) external {
            require(msg.sender==to); asset.transferFrom(from,to,n); }
          function fromOwner(address from,address to,uint n) external {
            require(msg.sender==from); asset.transferFrom(from,to,n); }
          function own(address to,uint n) external { asset.transferFrom(msg.sender,to,n); }
          function release(address receiver,uint n) external { require(n>0); asset.transfer(receiver,n); }
          function restricted(address receiver,uint n) external {
            require(msg.sender==steward); asset.transfer(receiver,n); }
        }'''
        idx,ctx=compile_review_context(source)
        rows=general_authority_sites(idx,ctx,'example.sol')
        by_fn={ctx['raw'][r['entry_ast_id']]['name']:r for r in rows}
        self.assertEqual(set(by_fn),{'change','release'})
        self.assertEqual(by_fn['change']['rule'],'subject_mismatch')
        self.assertEqual(next(p['quote'] for p in by_fn['change']['related'] if p['role']=='affected_principal'),'from')
        self.assertEqual(by_fn['release']['rule'],'missing_auth')
        self.assertNotIn('affected_principal',{p['role'] for p in by_fn['release']['related']})
        same_name=source.replace('function balanceOf(address a)', 'function unrelated(address a)')
        idx,ctx=compile_review_context(same_name)
        self.assertFalse(general_authority_sites(idx,ctx,'example.sol'))

    def test_hidden_identity_in_scalar_helper_argument_or_effect_operand_abstains(self):
        helper='function adjust(address a,bool ok) internal { require(ok); delete quotas[a]; }'
        self.assertEqual(self.check_body('adjust(subject,staff[msg.sender]);',helper),[])
        checked_amount='function checked(uint n) private view returns(uint) {require(msg.sender==admin); return n;}'
        self.assertEqual(self.check_body('quotas[subject]-=checked(amount);',checked_amount),[])
        self.assertEqual(self.check_body('quotas[subject]-=0;'),[])

    def test_omitted_normalized_control_effect_or_link_abstains(self):
        from contract_evidence.source.alignment_scopes import verified_ast_context

        code='''contract Example { mapping(address=>uint) q;
          function edit(address target,address other) external { require(msg.sender==other); --q[target]; }
        }'''
        index,ctx=compile_review_context(code)
        row,=general_authority_sites(index,ctx,'example.sol')
        self.assertEqual(row['rule'],'subject_mismatch')
        omitted={row['entry_ast_id'], row['ast_id'], ctx['nodes'][row['ast_id']]['parent_id']}
        omitted.update(p['ast_id'] for p in row['related_evidence'])
        for ident in omitted:
            with self.subTest(ident=ident):
                partial=dict(index,ast_nodes=[n for n in index['ast_nodes'] if n['id']!=ident])
                checked=verified_ast_context(partial)
                self.assertIn(ident,checked['raw'])
                self.assertNotIn(ident,checked['nodes'])
                self.assertEqual(general_authority_sites(partial,checked,'example.sol'),[])

    def test_local_subject_guard_does_not_authorize_shared_configuration(self):
        source='''contract Hub { uint limit; uint used; address steward;
          function applyLimit(address self,uint n) external { require(self==msg.sender); limit=n; }
          function nominate(address self,address next) external { require(self==msg.sender); steward=next; }
          function consume(uint n) external { require(msg.sender==steward); used+=limit*n; }
          function guarded(uint n) external { require(msg.sender==steward); limit=n; }
        }'''
        idx,ctx=compile_review_context(source)
        rows=general_authority_sites(idx,ctx,'example.sol')
        self.assertEqual({(r['quote'],r['rule']) for r in rows},
                         {('limit=n','subject_mismatch'),('steward=next','subject_mismatch')})
        self.assertTrue(all(any(p['role']=='checked_principal' for p in r['related']) for r in rows))

    def test_typed_supply_calls_distinguish_receiver_from_debited_account(self):
        source='''interface Asset { function balanceOf(address a) external view returns(uint);
          function totalSupply() external view returns(uint);
          function mint(address receiver,uint n) external; function burn(uint n) external;
          function burnFrom(address owner,uint n) external; }
        contract Custody { Asset asset; address admin;
          function issue(address to,uint n) external {require(to==msg.sender); asset.mint(to,n);}
          function trusted(address to,uint n) external {require(admin==msg.sender); asset.mint(to,n);}
          function shrink(uint n) external {asset.burn(n);}
          function consume(address owner,uint n) external {asset.burnFrom(owner,n);}
          function own(address owner,uint n) external {require(msg.sender==owner); asset.burnFrom(owner,n);}
        }'''
        def observed(text):
            index,ctx=compile_review_context(text)
            return {ctx['raw'][r['entry_ast_id']]['name']:r['rule']
                    for r in general_authority_sites(index,ctx,'example.sol')}
        self.assertEqual(observed(source),{'issue':'subject_mismatch','shrink':'missing_auth','consume':'missing_auth'})
        self.assertEqual(observed(source.replace('totalSupply()', 'unrelatedCount()')), {})

    def test_pure_scalar_guards_and_bound_events_preserve_admission(self):
        extra='event Changed(address person,uint value);'
        code='emit Changed(subject,uint64(amount)); require(amount+2>1); quotas[subject]-=amount; emit Changed(subject,amount);'
        self.assertEqual(self.check_body(code,extra)[0][0],'missing_auth')
        self.assertEqual(self.check_body('require(subject!=address(0)); quotas[subject]-=amount; require(amount>0);')[0][0],
                         'missing_auth')

    def test_unresolved_effect_locates_only_and_known_gate_still_suppresses(self):
        template='''contract Ledger { mapping(address=>uint) quota; address governor;
          event Changed(uint n); function inspect(uint n) internal virtual returns(uint){return n;}
          function run(address subject,uint n) external { GUARD quota[subject]-=n; emit Changed(inspect(n)); }
        }'''
        def sites(guard):
            index,ctx=compile_review_context(template.replace('GUARD',guard))
            return general_authority_sites(index,ctx,'example.sol')
        row,=sites('')
        self.assertEqual((row['rule'],row['admission_eligible'],row['static_vote'],row['guard_scope_incomplete']),
                         ('unresolved_authority_effect',False,False,True))
        self.assertEqual(row['quote'],'quota[subject]-=n')
        self.assertTrue(row['location_only'])
        self.assertEqual(sites('require(msg.sender==governor);'),[])
        self.assertEqual(sites('require(msg.sender==subject);'),[])

    def test_compiler_distinguishes_legacy_builtin_from_user_function(self):
        from copy import deepcopy
        from contract_evidence.source.alignment_scopes import verified_ast_context
        from contract_evidence.source.source_index import _ast_walk

        index,_=compile_review_context('''contract A {mapping(address=>uint) q; address owner;
          function test(address subject,uint n) external {require(n>0); q[subject]-=n;} }''')
        def observed(typ):
            clone=deepcopy(index)
            ident=next(n for n,_ in _ast_walk(clone['compiler_ast']['ast']) if n.get('name')=='require')
            desc=ident['typeDescriptions']
            desc['typeIdentifier']=desc['typeIdentifier'].replace('t_function_require_pure',typ)
            ident['referencedDeclaration']=2**26
            ctx=verified_ast_context(clone)
            return [r['rule'] for r in general_authority_sites(clone,ctx,'example.sol')]
        self.assertEqual(observed('t_function_require_pure'),['missing_auth'])
        self.assertEqual(observed('t_function_internal_pure'),['unresolved_authority_effect'])
