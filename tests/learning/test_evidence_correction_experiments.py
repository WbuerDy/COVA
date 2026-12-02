"""CPU filesystem checks for a supervised replay and a genuinely paired run."""
from copy import deepcopy
import hashlib
import importlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from tests.learning.test_source_packet_readiness import case
from tests.learning.test_evidence_completion_training import CharacterTokenizer
from contract_evidence.learning import evidence_completion as env
from contract_evidence.learning.evidence_completion_training import collect_trajectory, preflight_episode
from types import SimpleNamespace


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(path, value):
    Path(path).write_text(json.dumps(value, allow_nan=False))


def lines(path, rows):
    Path(path).write_text(''.join(json.dumps(row, allow_nan=False) + '\n' for row in rows))


def module(name):
    if importlib.util.find_spec('scripts.' + name) is None:
        raise AssertionError('Missing experiment tool: ' + name)
    return importlib.import_module('scripts.' + name)


def seal(training):
    write(training / 'receipt-checksums.json', {p.name: sha(p) for p in training.iterdir()
                                             if p.is_file() and p.name != 'receipt-checksums.json'})
    audit = dict(status='passed', passed=True, training_success=True,
        binding=dict(training_dir=str(training.resolve()), receipt_checksums_sha256=sha(training / 'receipt-checksums.json'),
                     run_sha256=sha(training / 'run.json')))
    common=training.parent.parent
    if (common/'predeclared-design.json').is_file():
        audit.update(predeclared_design=dict(path=str(common/'predeclared-design.json'),sha256=sha(common/'predeclared-design.json')),
            source_snapshot=dict(path=str(common/'source-snapshot.json'),sha256=sha(common/'source-snapshot.json')),
            data_manifest_sha256=read_run(training)['data_manifest_sha256'])
    write(training.parent / 'completion-audit.json',audit)


def small_replay(root):
    episode = env.build_packet_episodes(case(root), root=root, split='train',
                                             split_group='bank', seed=29)[0]
    episode['view_id'] = 'matched-view'
    tokenizer = CharacterTokenizer()
    args = SimpleNamespace(max_length=40000, max_new_tokens=512)
    item = preflight_episode(episode, tokenizer, env, root=root, max_length=args.max_length,
                             max_new_tokens=args.max_new_tokens)
    # A valid terminal with no required relation is a verified negative sample.
    action = dict(evidence=episode['required_ids'], relations=[], requests=[], status='ready', missing=[])
    text = json.dumps(action)
    rollout = collect_trajectory(episode, tokenizer, env, args, root=root,
        sample_fn=lambda prompt: (tokenizer.encode(text) + [1], text))
    outer = dict(phase='rl', base_episode_id='base', view_seed=86, exposure_index=937,
                 base_episode_visit=11, training_view=episode,
                 **{k: item[k] for k in ('initial_state', 'demonstrations', 'preflight')})
    training = root / 'historical' / 'training'; training.mkdir(parents=True)
    parent = training / 'adapter-sft'; parent.mkdir(); (parent / 'adapter_model.safetensors').write_bytes(b'parent')
    run = dict(config=dict(root=str(root), model='local-model', max_length=40000, max_new_tokens=512,
                           group_size=2, reward_module='contract_evidence.learning.evidence_completion',
                           safe_terminal_advantages=True, teacher_retrieval_policy='required'),
               sft_adapter_files={'adapter_model.safetensors': sha(parent / 'adapter_model.safetensors')})
    write(training / 'run.json', run)
    lines(training / 'training-views.jsonl', [dict(outer, phase='sft-control'), outer])
    records = [dict(deepcopy(rollout), group=29, trajectory=i, base_episode_id='base', view_seed=86,
                    training_view=episode, episode_id=episode['episode_id'], variant=episode['variant']) for i in range(2)]
    lines(training / 'rollout-trajectories.jsonl', records)
    seal(training)
    return training, parent, outer, records


def read_run(training):
    return json.loads((training/'run.json').read_text())


def paired_fixture(root):
    write(root/'predeclared-design.json',{'experiment':'frozen paired fixture'})
    write(root/'source-snapshot.json',{'predeclared_design_sha256':sha(root/'predeclared-design.json')})
    source = root / 'frozen.py'; source.write_text('frozen source\n')
    data = root / 'data'; data.mkdir()
    for name in ('train.jsonl', 'validation.jsonl', 'manifest.json'): (data / name).write_text('{}\n')
    parent = root / 'parent'; parent.mkdir(); (parent / 'adapter_model.safetensors').write_bytes(b'parent')
    files = {'adapter_model.safetensors': sha(parent / 'adapter_model.safetensors')}
    decision = dict(index=0, messages=[dict(role='user', content='actual state')], prompt_ids=[1, 2],
        prompt_text='actual state', target_text=None, target_ids=None, state={'done': False}, action_ids=[3],
        action_text='action', next_state={'done': True}, shifted_action_mask=[False, True],
        eos_terminated=True, hit_token_limit=False, tool_results=[], old_logprobs=[-0.5], reference_logprobs=[-0.6])
    rows = [dict(group=g, trajectory=t, base_episode_id='base', view_seed=g,
        training_view={'view_id':str(g)}, episode_id='base', variant='organize', decisions=[deepcopy(decision)],
        initial_state={'done':False}, final_state={'done':True}, diagnostics={'exact':False}, reward=-0.75,
        action_tokens=1, queries=0, initial_queries=0, policy_queries=0, decision_count=1)
        for g in (1, 2, 3) for t in (0, 1)]
    paths=[]
    for enabled in (False, True):
        training=root / ('candidate' if enabled else 'baseline') / 'training'; training.mkdir(parents=True)
        config=dict(output=str(training), verified_terminal_correction=enabled, model='local', data=str(data),
                    init_adapter=str(parent), rl_steps=3, group_size=2, sft_steps=0, sft_control_steps=3)
        run=dict(config=config, implementation={str(source):sha(source)},
            data_files={s:sha(data / (s+'.jsonl')) for s in ('train','validation')},
            data_manifest_sha256=sha(data/'manifest.json'), model={'path':'local', 'files':{'config.json':'model'}},
            initial_adapter_files=files, sft_adapter_files=files, reference_adapter_files=files,
            sft_restored_exact_after_control=True, sft_control={'rng_restored_before_rl':True},
            rl_entry_rng={'cpu_sha256':'cpu','cuda_sha256':['cuda']})
        for adapter in ('adapter-sft','adapter-reference'):
            d=training/adapter;d.mkdir();(d/'adapter_model.safetensors').write_bytes(b'parent')
        write(training/'run.json',run)
        count=int(enabled)
        write(training/'status.json',dict(status='completed',stage='training',teacher_correction_optimizer_steps=count,
            sft_optimizer_steps=0, sft_control_optimizer_steps=3, rl_optimizer_steps=1,
            optimizer_steps=4+count,policy_lineage_optimizer_steps=1+count))
        lines(training/'rollout-trajectories.jsonl', rows)
        lines(training/'rl-progress.jsonl',[dict(group=g, teacher_correction_optimizer_updated=enabled and g==2,
                teacher_correction_optimizer_steps=count if g>=2 else 0) for g in (1,2,3)])
        if enabled: lines(training/'teacher-corrections.jsonl',[dict(group=2,teacher_correction_optimizer_steps=1)])
        lines(training/'training-views.jsonl',[{'phase':'rl','id':g} for g in (1,2,3)])
        write(training/'evaluation-summary.json',{'rl':{'episodes':6,'exact_rate':0.5,'pending_count':0}})
        seal(training); paths.append(training)
    return paths


class ComparatorTests(unittest.TestCase):
    def compare(self, paths):
        return module('compare_evidence_correction_runs').compare_runs(*paths)

    def test_valid_pair_includes_triggering_group_and_reports_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths=paired_fixture(Path(tmp)); result=self.compare(paths)
            self.assertTrue(result['paired_valid'],result)
            self.assertEqual(result['first_correction_group'],2)
            self.assertEqual(result['compared_samples'],4)
            self.assertEqual(result['accounting']['candidate']['teacher_correction_optimizer_steps'],1)
            self.assertEqual(result['metrics']['baseline']['rl']['episodes'],6)

    def test_prefix_triggering_group_is_exact_but_later_suffix_may_differ(self):
        for group,valid in ((1,False),(2,False),(3,True)):
            with self.subTest(group=group), tempfile.TemporaryDirectory() as tmp:
                paths=paired_fixture(Path(tmp)); p=paths[1]/'rollout-trajectories.jsonl'
                rows=[json.loads(l) for l in p.read_text().splitlines()]
                rows[(group-1)*2]['decisions'][0]['action_text']='different'
                lines(p,rows);seal(paths[1]); result=self.compare(paths)
                self.assertEqual(result['paired_valid'],valid,result)

    def test_no_trigger_compares_all_groups(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths=paired_fixture(Path(tmp)); p=paths[1]
            (p/'teacher-corrections.jsonl').unlink()
            status=json.loads((p/'status.json').read_text());status.update(teacher_correction_optimizer_steps=0,
                optimizer_steps=4,policy_lineage_optimizer_steps=1);write(p/'status.json',status)
            lines(p/'rl-progress.jsonl',[dict(group=g,teacher_correction_optimizer_updated=False,
                teacher_correction_optimizer_steps=0) for g in (1,2,3)]);seal(p)
            result=self.compare(paths);self.assertTrue(result['paired_valid'],result)
            self.assertEqual(result['trigger_status'],'untriggered');self.assertEqual(result['compared_samples'],6)
            rows=[json.loads(l) for l in (p/'rollout-trajectories.jsonl').read_text().splitlines()]
            rows[-1]['reward']=1;lines(p/'rollout-trajectories.jsonl',rows);seal(p)
            self.assertFalse(self.compare(paths)['paired_valid'])

    def test_missing_duplicate_and_missing_decision_fields_are_rejected(self):
        for change in ('sample','group','duplicate','field','decision'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp:
                paths=paired_fixture(Path(tmp));p=paths[1]/'rollout-trajectories.jsonl'
                rows=[json.loads(l) for l in p.read_text().splitlines()]
                if change=='sample':rows.pop()
                elif change=='group':rows=[r for r in rows if r['group']!=3]
                elif change=='duplicate':rows.append(deepcopy(rows[0]))
                elif change=='field':del rows[0]['initial_queries']
                else:del rows[0]['decisions'][0]['prompt_ids']
                lines(p,rows);seal(paths[1]);self.assertFalse(self.compare(paths)['paired_valid'])

    def test_only_finite_logprobs_have_a_fixed_absolute_tolerance(self):
        for delta,valid in ((0.0000005,True),(0.000002,False)):
            with self.subTest(delta=delta),tempfile.TemporaryDirectory() as tmp:
                paths=paired_fixture(Path(tmp));p=paths[1]/'rollout-trajectories.jsonl'
                rows=[json.loads(l) for l in p.read_text().splitlines()]
                rows[0]['decisions'][0]['old_logprobs'][0]+=delta
                lines(p,rows);seal(paths[1]);self.assertEqual(self.compare(paths)['paired_valid'],valid)

    def test_changed_common_inputs_or_missing_explicit_default_off_fail(self):
        for field in ('parent','data','rng','views','config','implementation','default_off','restored','receipt','audit','binding','malformed'):
            with self.subTest(field=field),tempfile.TemporaryDirectory() as tmp:
                paths=paired_fixture(Path(tmp));p=paths[1];run=json.loads((p/'run.json').read_text())
                if field=='parent':run['initial_adapter_files']['adapter_model.safetensors']='changed'
                elif field=='data':run['data_files']['train']='changed'
                elif field=='rng':run['rl_entry_rng']['cuda_sha256']=['changed']
                elif field=='views':(p/'training-views.jsonl').write_text('{}\n')
                elif field=='config':run['config']['temperature']=0.9
                elif field=='implementation':run['implementation']={}
                elif field=='default_off':
                    b=json.loads((paths[0]/'run.json').read_text());del b['config']['verified_terminal_correction'];write(paths[0]/'run.json',b);seal(paths[0])
                elif field=='restored':run['sft_restored_exact_after_control']=False
                write(p/'run.json',run);seal(p)
                if field=='receipt':(p/'status.json').write_text('{}')
                elif field=='audit':(p.parent/'completion-audit.json').unlink()
                elif field=='binding':
                    a=json.loads((p.parent/'completion-audit.json').read_text());a['binding']['run_sha256']='wrong';write(p.parent/'completion-audit.json',a)
                elif field=='malformed':(p/'receipt-checksums.json').write_text('{')
                self.assertFalse(self.compare(paths)['paired_valid'])


    def test_malformed_nested_objects_return_explicit_invalid_pair(self):
        fields=('predeclared_design','source_snapshot','config','rl_entry_rng','sft_control',
                'implementation','initial_adapter_files','data_files','model','decision')
        for field in fields:
            for malformed in (None,[],[1]):
                with self.subTest(field=field,value=malformed),tempfile.TemporaryDirectory() as tmp:
                    paths=paired_fixture(Path(tmp));p=paths[1]
                    if field in ('predeclared_design','source_snapshot'):
                        path=p.parent/'completion-audit.json';audit=json.loads(path.read_text())
                        audit[field]=malformed;write(path,audit)
                    else:
                        if field=='decision':
                            path=p/'rollout-trajectories.jsonl';rows=[json.loads(l) for l in path.read_text().splitlines()]
                            rows[0]['decisions'][0]=malformed;lines(path,rows)
                        else:
                            run=read_run(p);run[field]=malformed;write(p/'run.json',run)
                        seal(p)
                    result=self.compare(paths)
                    self.assertFalse(result['paired_valid']);self.assertTrue(result['failures'])

    def test_malformed_audit_object_returns_explicit_invalid_pair(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths=paired_fixture(Path(tmp));write(paths[1].parent/'completion-audit.json',[])
            result=self.compare(paths)
            self.assertFalse(result['paired_valid']);self.assertTrue(result['failures'])

    def test_independent_audit_design_snapshot_and_manifest_bindings_are_required(self):
        for kind in ('missing_design','design_drift','snapshot_drift','snapshot_design','manifest','failed','wrong_dir'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as tmp:
                paths=paired_fixture(Path(tmp));p=paths[1];audit_path=p.parent/'completion-audit.json'
                audit=json.loads(audit_path.read_text())
                if kind=='missing_design':del audit['predeclared_design']
                elif kind=='design_drift':Path(audit['predeclared_design']['path']).write_text('{}')
                elif kind=='snapshot_drift':Path(audit['source_snapshot']['path']).write_text('{}')
                elif kind=='snapshot_design':
                    write(Path(tmp)/'source-snapshot.json',{'predeclared_design_sha256':'wrong'})
                    audit['source_snapshot']['sha256']=sha(Path(tmp)/'source-snapshot.json')
                elif kind=='manifest':audit['data_manifest_sha256']='wrong'
                elif kind=='failed':audit['status']='failed'
                else:audit['binding']['training_dir']=str(paths[0])
                write(audit_path,audit)
                self.assertFalse(self.compare(paths)['paired_valid'])


class ReplayValidationTests(unittest.TestCase):
    def test_reconstructs_real_view_without_guessing_exposure_offsets(self):
        with tempfile.TemporaryDirectory() as tmp:
            training,parent,outer,rows=small_replay(Path(tmp))
            result=module('probe_verified_terminal_correction').load_replay(training.parent,
                initial_adapter=parent,tokenizer=CharacterTokenizer(),group=29)
            self.assertEqual(result['item']['exposure_index'],937)
            self.assertEqual(result['selection']['matched_trajectory_indices'],[0,1])
            self.assertEqual(result['initial_adapter'],str(parent.resolve()))
            self.assertEqual(result['info']['skip_reason'],'zero_variance')
            self.assertEqual(result['item']['episode'],outer['training_view'])

    def test_rejects_receipt_parent_token_state_and_source_drift_before_model_loading(self):
        for change in ('receipt','parent','tokens','initial_state','source','duplicate_view','duplicate_sample'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);training,parent,outer,rows=small_replay(root)
                if change=='parent':(parent/'adapter_model.safetensors').write_bytes(b'changed')
                elif change=='tokens':outer['demonstrations'][-1]['target_ids'][0]+=1
                elif change=='initial_state':outer['initial_state']['visible_ids']=[]
                elif change=='source':(root/'bank.sol').write_text('changed')
                elif change=='duplicate_sample':rows.append(deepcopy(rows[0]));lines(training/'rollout-trajectories.jsonl',rows)
                if change in ('tokens','initial_state','duplicate_view'):
                    lines(training/'training-views.jsonl',[outer,deepcopy(outer)] if change=='duplicate_view' else [outer])
                seal(training)
                if change=='receipt':(training/'run.json').write_text('{}')
                with self.assertRaises(ValueError):module('probe_verified_terminal_correction').load_replay(training.parent,
                    initial_adapter=parent,tokenizer=CharacterTokenizer(),group=29)

    def test_cli_defaults_to_sft_parent_and_refuses_nonempty_output(self):
        probe=module('probe_verified_terminal_correction')
        with tempfile.TemporaryDirectory() as tmp:
            training,parent,_,_=small_replay(Path(tmp));output=Path(tmp)/'out';output.mkdir();(output/'receipt').write_text('keep')
            args=probe.parser().parse_args(['--run',str(training.parent),'--output',str(output)])
            self.assertIsNone(args.initial_adapter)
            with self.assertRaisesRegex(ValueError,'empty'):
                probe.main(['--run',str(training.parent),'--output',str(output)])
            self.assertEqual((output/'receipt').read_text(),'keep')


@unittest.skipUnless(importlib.util.find_spec('peft'), 'CPU PEFT dependency unavailable')
class SingleUpdateDiagnosticTests(unittest.TestCase):
    def test_real_cpu_diagnostic_takes_one_step_and_records_exact_reference(self):
        import torch
        from transformers import Qwen2Config,Qwen2ForCausalLM
        from peft import LoraConfig,get_peft_model
        from contract_evidence.learning.evidence_completion_training import completion_advantages,select_verified_terminal_correction
        probe=module('probe_verified_terminal_correction')
        self.assertTrue(callable(getattr(probe,'measure_once',None)),'One-step measurement is missing')
        torch.set_num_threads(1);torch.manual_seed(42)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);training,_,outer,rows=small_replay(root)
            item=dict(episode=outer['training_view'],**{k:outer[k] for k in
                ('initial_state','demonstrations','preflight','base_episode_id','view_seed','exposure_index')})
            # Only this tiny model fixture substitutes a short vocabulary encoding.
            item['demonstrations'][-1].update(prompt_ids=[3,4],target_ids=[7,8])
            for row in rows:row['decisions'][-1]['prompt_ids']=[3,4]
            advantages,info=completion_advantages([r['diagnostics'] for r in rows],safety_gate=True)
            replay=dict(item=item,trajectories=rows,info=info,selection=select_verified_terminal_correction(item,rows,info=info))
            model=get_peft_model(Qwen2ForCausalLM(Qwen2Config(vocab_size=31,hidden_size=16,
                intermediate_size=32,num_hidden_layers=1,num_attention_heads=2,num_key_value_heads=2,
                max_position_embeddings=64,attention_dropout=0.0)),
                LoraConfig(r=2,lora_alpha=4,lora_dropout=0.0,target_modules=['q_proj','v_proj'],task_type='CAUSAL_LM'))
            parent=root/'tiny-parent';model.save_pretrained(parent,safe_serialization=True)
            model.load_adapter(str(parent),adapter_name='reference',is_trainable=False);model.set_adapter('default')
            args=SimpleNamespace(root=str(root),max_grad_norm=1.0,verified_terminal_correction=True,
                                 max_length=64,max_new_tokens=2,temperature=0.8)
            result=probe.measure_once(model,CharacterTokenizer(),replay,args,env)
            self.assertTrue(result['integrity_passed'],result['checks'])
            self.assertEqual(result['optimizer_steps'],1);self.assertEqual(result['rl_optimizer_steps'],0)
            self.assertEqual(result['teacher_target_tokens'],2)
            self.assertEqual(set(result['checks']['adam_parameter_steps']),{1})
            self.assertGreater(result['correction']['metrics']['gradient_norm'],0)
            self.assertTrue(result['checks']['changed_actor_tensors'])
            self.assertEqual(result['tensor_receipts']['reference_before'],result['tensor_receipts']['reference_after'])
            self.assertFalse(result['is_on_policy_rl'])
            for when in ('before','after'):
                self.assertGreater(result[when]['target_nll'],0)
                self.assertEqual(result[when]['diagnostics'],env.score_state(item['episode'],result[when]['next_state']))
            for name,parameter in model.named_parameters():
                if '.reference.' in name:parameter.requires_grad_(True)
            with self.assertRaisesRegex(ValueError,'frozen'):
                probe.measure_once(model,CharacterTokenizer(),replay,args,env)


if __name__=='__main__':unittest.main()
