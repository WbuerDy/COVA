#!/usr/bin/env python3
"""Fresh A/static, B/base-3B, C/LoRA-3B development study; no ELSA jobs.

Stages: freeze, small, verify, score. Each generation stage is exclusive and
cannot resume. All calls publish durable reservations before execution.
"""
import argparse
from collections import Counter, defaultdict
import copy
import os
from pathlib import Path
import shutil
import sys
import time

CODE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(CODE))
from contract_evidence.learning.small_model_training import (file_sha256, sha256, directory_hashes,
    run_predictions, aggregate_usage)
from contract_evidence.runtime.small_model_candidates import ZERO, _verifier_usage
from scripts.experiments.run_paired_experiment import save, read, now

ARMS = ('static', 'base3b', 'tuned3b')
FAMILY_POLICY = 'smartbugs-elsa-legacy-union-v1'


def select_records(records, per_stratum=2):
    if len({r['id'] for r in records}) != len(records):
        raise ValueError('Duplicate input IDs')
    if per_stratum is None:
        return copy.deepcopy(sorted(records,key=lambda r:r['id']))
    if type(per_stratum) is not int or per_stratum < 1:
        raise ValueError('Positive stratum count required')
    groups = defaultdict(list)
    for record in records:
        groups[record['truth']].append(record)
    if any(len(rows) < per_stratum for rows in groups.values()):
        raise ValueError('Insufficient records in a stratum')
    return [copy.deepcopy(r) for label in sorted(groups)
            for r in sorted(groups[label], key=lambda r: sha256('42:' + r['id']))[:per_stratum]]


def inference_input(record):
    if record.get('upstream_cost') != ZERO:
        raise ValueError('Expected known-zero static upstream cost')
    keys = ('id', 'source', 'snapshot_id', 'filename', 'dependencies', 'compiler_ast',
            'evidence', 'tool_runs', 'upstream_cost', 'static_collection',
            'static_confirmation', 'arithmetic_confirmation', 'reentry_confirmation')
    return {key: copy.deepcopy(record[key]) for key in keys if key in record}


def common_input(record, labels):
    from contract_evidence.collection.candidate_discovery import discover_candidates
    return discover_candidates(inference_input(record), labels, policy='source_patterns_v1')


def reserve(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x') as stream:
        stream.write(now() + '\n'); stream.flush(); os.fsync(stream.fileno())
    descriptor = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def durable_run(path, initial, analyze):
    path = Path(path)
    if path.exists():
        raise FileExistsError(path)
    reserve(path.with_suffix('.started'))
    started = time.monotonic()
    latest = copy.deepcopy(initial)
    def publish(row):
        nonlocal latest
        latest = copy.deepcopy(row)
        latest.update(execution_state='running', updated_at=now(), wall_seconds=time.monotonic()-started)
        save(path, latest)
    publish(latest)
    try:
        publish(analyze(publish))
    except Exception as error:
        latest.update(status='failed', error=f'{type(error).__name__}: {error}')
    latest.update(execution_state='terminal', finished_at=now(), wall_seconds=time.monotonic()-started)
    save(path, latest)
    usage = latest.get('usage')
    if usage is None or usage.get('unknown_usage_calls') or (usage.get('total_tokens') is None and 'total_tokens' in usage):
        raise RuntimeError('Unknown usage; automatic continuation/retry forbidden: ' + str(path))
    if any(e.get('usage') is None for e in latest.get('ledger', [])):
        raise RuntimeError('Unknown usage; automatic continuation/retry forbidden: ' + str(path))
    return latest


def candidate_states(row):
    """Audit bindings, not positional C IDs, identify common original candidates."""
    packet = row.get('evidence_packet') or {}
    audit = row.get('evidence_audit') or {}
    native = {c['id']: c for c in audit.get('aligned', {}).get('candidates', [])}
    mapping = audit.get('id_maps', {}).get('C', {})
    checks = {c['candidate_id']: c['verdict'] for c in row.get('checks', [])}
    states = defaultdict(list)
    for candidate in packet.get('candidates', []):
        cid = candidate['id']; item = native.get(mapping.get(cid))
        if not item:
            raise ValueError('Missing audit identity for candidate ' + cid)
        key = sha256(dict(source=row['source_material_sha256'], category=candidate['category'],
            file=item.get('file'), anchors=sorted(item.get('anchor_ids', [])),
            reports=sorted(item.get('record_ids', [])), hypothesis=item.get('hypothesis')))
        states[key].append(checks.get(cid, 'unfinished'))
    return states


def pair_candidates(baseline, treatment):
    a, b = candidate_states(baseline), candidate_states(treatment)
    ambiguous = {key for key in a.keys() | b.keys() if len(a.get(key, [])) > 1 or len(b.get(key, [])) > 1}
    common = (a.keys() & b.keys()) - ambiguous
    return dict(common=len(common), ambiguous_keys=len(ambiguous),
        missing_baseline=sum(len(a[k]) for k in a.keys() - b.keys()),
        transitions=dict(Counter(a[k][0]+'->'+b[k][0] for k in common)),
        new_verdicts=dict(Counter(v for k in b.keys()-a.keys() for v in b[k])),
        ambiguous_baseline_candidates=sum(len(a.get(k, [])) for k in ambiguous),
        ambiguous_treatment_candidates=sum(len(b.get(k, [])) for k in ambiguous))


def freeze(root, inputs, old_config, per_stratum):
    root.mkdir(parents=True, exist_ok=False)
    records = select_records(read(inputs), per_stratum)
    old = read(old_config)
    config = dict(schema='own-small-model-ablation-v1', created_at=now(), ids=[r['id'] for r in records],
        design=('all supplied records' if per_stratum is None else 'stratified development regression')+
            '; one stochastic verifier replicate; not an untouched test set',
        arms=ARMS, family_policy=FAMILY_POLICY, evaluation_labels=old['evaluation_labels'],
        small_model=str((CODE/'.models/Qwen2.5-Coder-3B-Instruct').resolve()),
        small_provenance=str((CODE/'work/small-model-candidates-20261112/model-provenance.json').resolve()),
        adapter=str((CODE/'work/small-model-candidates-20261112/train-qwen3b-v2-r1/adapter').resolve()),
        model=old['model'], tokenizer=old['model_path'], api_base=old['api_base'],
        tokenizer_sha256=old['tokenizer_sha256'], total_budget=1048576,
        verifier=dict(context_window=98304, max_output_tokens=4096, timeout=1200,
            temperature=1, execution_steps=True, reasoning_method='grounded_evidence_v2',
            full_report=True, candidate_discovery='source_patterns_v1', input_encoding='shared_structures_v1',
            max_supplement_rounds=2),
        small=dict(window_lines=80,window_overlap=20,max_windows=32,max_candidates=16,
            max_input_tokens=3584,max_new_tokens=512,output_policy='single_json_fence_v1'),
        max_small_candidates=16, seed=42, shared_discovery='source_patterns_v1',
        input_file_sha256=file_sha256(inputs), input_path=str(inputs.resolve()),
        training_manifest_sha256=file_sha256(CODE/'datasets/small-model-public-500-v2/manifest.json'),
        adapter_identity=read(Path(CODE/'work/small-model-candidates-20261112/train-qwen3b-v2-r1/adapter-identity.json')),
        schedule=[dict(id=r['id'],arm=arm) for i,r in enumerate(records) for arm in ARMS[i%3:]+ARMS[:i%3]])
    # Common expansion precedes both small-model arms. Rediscovery would let
    # added small reports suppress or replace capped baseline pattern sites.
    config['verifier']['candidate_discovery']=None
    save(root/'config.json',config)
    save(root/'evaluation-records.json',records)
    from contract_evidence.common.taxonomy import expand_native_labels
    labels=expand_native_labels(config['evaluation_labels'],family_policy=FAMILY_POLICY)
    for record in records:
        common,audit=common_input(record,labels)
        save(root/'inputs'/f'{record["id"]}.json',common)
        save(root/'common-discovery'/f'{record["id"]}.json',audit)
    for folder in ('contract_evidence','scripts'):
        for path in (CODE/folder).rglob('*.py'):
            target=root/'code_snapshot'/path.relative_to(CODE)
            target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(path,target)
    files={str(p.relative_to(root)):file_sha256(p) for p in sorted(root.rglob('*')) if p.is_file()}
    save(root/'freeze.json',dict(files=files,created_at=now()))
    return dict(samples=len(records),strata=dict(Counter(r['truth'] for r in records)),ids=config['ids'])


def check_freeze(root):
    for name, expected in read(root/'freeze.json')['files'].items():
        if file_sha256(root/name) != expected:
            raise ValueError('Frozen file changed: '+name)
    return read(root/'config.json')


def empty_usage():
    return dict(calls_attempted=0,prompt_tokens=0,completion_tokens=0,total_tokens=0,elapsed_seconds=0.,unknown_usage_calls=0)


def publish_prediction(publish, artifact):
    artifact['run_state']='running'
    publish(artifact)
    # Pending is the required pre-call reservation. Failed is terminal and
    # unknown: stop now, before run_predictions can attempt another window.
    if any(c['status']=='failed' and not c['usage_known'] for r in artifact['records'] for c in r['calls']):
        raise RuntimeError('Unknown usage after failed candidate generation')


def small(root, config):
    from scripts.training.train_small_candidate import model_identity
    from transformers import AutoModelForCausalLM, AutoTokenizer, set_seed
    import torch
    set_seed(config['seed'])
    identity=model_identity(config['small_model'],config['small_provenance'])
    tokenizer=AutoTokenizer.from_pretrained(config['small_model'],local_files_only=True)
    identity.update(adapter_path=None,adapter_files={},
        tokenizer_files={name:identity['base_files'][name] for name in ('tokenizer.json','tokenizer_config.json','vocab.json','merges.txt')},
        chat_template_sha256=sha256(tokenizer.chat_template))
    files=directory_hashes(config['adapter']);binding=config['adapter_identity']
    if files!=binding['files'] or binding['base']['revision']!=identity['revision'] or binding['base']['base_files']!=identity['base_files']:
        raise ValueError('Frozen adapter/base binding mismatch')
    model=AutoModelForCausalLM.from_pretrained(config['small_model'],local_files_only=True,dtype=torch.bfloat16).to('cuda').eval()
    def generate(ids):
        tensor=torch.tensor([ids],dtype=torch.long,device='cuda')
        with torch.inference_mode():
            output=model.generate(input_ids=tensor,attention_mask=torch.ones_like(tensor),do_sample=False,
                max_new_tokens=config['small']['max_new_tokens'],pad_token_id=tokenizer.pad_token_id,
                eos_token_id=tokenizer.eos_token_id,use_cache=True)
        torch.cuda.synchronize()
        tokens=output[0,len(ids):].tolist()
        return dict(output_token_ids=tokens,raw_output=tokenizer.decode(tokens,skip_special_tokens=True))
    for arm in ('base3b','tuned3b'):
        if arm=='tuned3b':
            from peft import PeftModel
            model=PeftModel.from_pretrained(model,config['adapter'],local_files_only=True).eval()
            identity=copy.deepcopy(identity);identity.update(adapter_path=config['adapter'],adapter_files=files)
        for identifier in config['ids']:
            record=read(root/'inputs'/f'{identifier}.json')
            def analyze(publish):
                def progress(artifact):
                    publish_prediction(publish,artifact)
                artifact=run_predictions([record],tokenizer,generate,identity,on_progress=progress,**config['small'])
                artifact.update(run_state='completed',seed=config['seed'])
                return artifact
            artifact=durable_run(root/'predictions'/arm/f'{identifier}.json',dict(id=identifier,usage=empty_usage()),analyze)
            if artifact.get('run_state')!='completed':
                raise RuntimeError('Candidate generation failed: '+identifier)
            print(arm,identifier,artifact['usage'],flush=True)


def verifier(root, config):
    from transformers import AutoTokenizer
    from contract_evidence.runtime.budget import LocalTokenizer
    from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
    from contract_evidence.runtime.small_model_candidates import analyze_small_large, validate_prediction_artifact
    from contract_evidence.evidence.runtime.evidence_supplement import validate_versions
    from scripts.experiments.run_smartbugs_evidence import validate_model_boundary
    from scripts.experiments.run_small_large_evidence import local_identity
    from contract_evidence.common.taxonomy import expand_native_labels
    tokenizer=LocalTokenizer(config['tokenizer'])
    small_tokenizer=AutoTokenizer.from_pretrained(config['small_model'],local_files_only=True)
    labels=expand_native_labels(config['evaluation_labels'],family_policy=config['family_policy'])
    artifacts={}
    for arm in ('base3b','tuned3b'):
        identity=None
        for identifier in config['ids']:
            artifact=read(root/'predictions'/arm/f'{identifier}.json')
            if identity is None:
                args=argparse.Namespace(small_model=config['small_model'],small_model_provenance=config['small_provenance'],
                    adapter=config['adapter'] if arm=='tuned3b' else None)
                identity=local_identity(args,artifact)
            if artifact.get('run_state')!='completed' or artifact['settings']!=dict(config['small'],do_sample=False):
                raise ValueError('Candidate phase incomplete or mismatched')
            validate_prediction_artifact(read(root/'inputs'/f'{identifier}.json'),artifact,small_tokenizer,identity)
            if artifact['usage']['unknown_usage_calls']:
                raise ValueError('Unknown candidate cost')
            artifacts[arm,identifier]=artifact
    save(root/'prediction-freeze.json',dict(files={str(p.relative_to(root)):file_sha256(p)
        for p in sorted((root/'predictions').rglob('*.json'))}))
    completed=[]
    for job in config['schedule']:
        arm,identifier=job['arm'],job['id'];record=read(root/'inputs'/f'{identifier}.json')
        initial=dict(id=identifier,status='incomplete',prediction=None,calls=0,ledger=[],
            usage=dict(input_tokens=0,output_tokens=0),all_calls_total_tokens=0)
        if arm!='static':
            initial=dict(id=identifier,status='incomplete',downstream=None,usage=artifacts[arm,identifier]['usage'])
        def analyze(publish):
            if arm=='static':
                row=analyze_evidence(record,tokenizer,config['model'],config['api_base'],labels=labels,
                    total_budget=config['total_budget'],on_progress=publish,**config['verifier'])
                validate_versions(row,labels,record,tokenizer=tokenizer)
                validate_model_boundary(row,labels,record=record)
            else:
                row=analyze_small_large(record,artifacts[arm,identifier],small_tokenizer=small_tokenizer,
                    tokenizer=tokenizer,model=config['model'],api_base=config['api_base'],labels=labels,
                    total_budget=config['total_budget'],max_small_candidates=config['max_small_candidates'],
                    expected_small_model=artifacts[arm,identifier]['model'],on_progress=publish,**config['verifier'])
            downstream=row if arm=='static' else row.get('downstream')
            if downstream and downstream.get('tokenizer_sha256')!=config['tokenizer_sha256']:
                raise ValueError('Verifier tokenizer differs from frozen configuration')
            return row
        result=durable_run(root/'results'/arm/f'{identifier}.json',initial,analyze)
        completed.append(dict(job,status=result['status'],wall_seconds=result['wall_seconds']))
        save(root/'progress.json',dict(completed=completed,total=len(config['schedule']),updated_at=now()))
        print(completed[-1],flush=True)


def score(root,config):
    from contract_evidence.evaluations.report_evaluation import project_supported_report,evaluate_reports
    from scripts.experiments.run_three_way_experiment import extra_labels
    records=read(root/'evaluation-records.json');downstream={};summaries={}
    for arm in ARMS:
        reports=[];usages=[];small_usages=[];rows={};counts=Counter();windows=Counter();statuses=Counter()
        for identifier in config['ids']:
            result=read(root/'results'/arm/f'{identifier}.json')
            if result.get('execution_state')!='terminal':
                raise ValueError('Nonterminal sample: '+identifier)
            statuses[result['status']]+=1
            row=result if arm=='static' else result.get('downstream')
            if row is None:
                row=dict(id=identifier,status='failed',execution_state='terminal',prediction=None,calls=0,
                    usage=dict(input_tokens=0,output_tokens=0),ledger=[],all_calls_total_tokens=0)
            rows[identifier]=row
            reports.append(project_supported_report(row))
            states=candidate_states(row)
            counts.update(v for values in states.values() for v in values)
            usages.append(_verifier_usage(row,result['wall_seconds']))
            if arm!='static':
                artifact=read(root/'predictions'/arm/f'{identifier}.json')
                small_usages.append(artifact['usage'])
                bound=artifact['records'][0]
                windows.update(skipped=len(bound['skipped_windows']),omitted=bound['windows_omitted'],
                    attempted=len(bound['calls']),json_valid=sum(c['json_valid'] for c in bound['calls']),
                    parsed_candidates=sum(len(c['candidates']) for c in bound['calls']))
        denominator=sum(counts.values())
        summaries[arm]=dict(evaluation=evaluate_reports(records,reports,config['evaluation_labels'],
            additional_labels=extra_labels(config['evaluation_labels'],family_policy=config['family_policy']),family_policy=config['family_policy']),
            statuses=dict(statuses),candidate_verdicts=dict(counts),insufficient_numerator=counts['insufficient'],
            candidate_denominator=denominator,insufficient_rate=counts['insufficient']/denominator if denominator else None,
            verifier_usage=aggregate_usage(usages),candidate_usage=aggregate_usage(small_usages),
            total_usage=aggregate_usage(usages+small_usages),small_windows=dict(windows))
        downstream[arm]=rows
    paired={arm:{identifier:pair_candidates(downstream['static'][identifier],downstream[arm][identifier])
        for identifier in config['ids']} for arm in ('base3b','tuned3b')}
    summary=dict(schema='own-small-model-ablation-summary-v1',complete=True,samples=len(records),arms=summaries,
        paired_candidates=paired,limitations=[config['design'],
            'Family truth is not exhaustive finding/location truth; no true-negative safety estimate.',
            'Adding source hypotheses does not prove risk and may not resolve missing semantic evidence.',
            'Candidate stages are included exactly once in total_usage; family evaluator costs cover verifier only.',
            'Generation elapsed time excludes small-model loading; phase status records include wall time.'])
    save(root/'summary.json',summary)
    return summary


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage',choices=('freeze','small','verify','score'))
    parser.add_argument('--output',required=True)
    parser.add_argument('--inputs',default='experiment_results/ours-mechanism143-14b-20261112-v11/inputs/SmartBugs-curated/records.json')
    parser.add_argument('--old-config',default='experiment_results/ours-mechanism143-14b-20261112-v11/config.json')
    parser.add_argument('--per-stratum',type=int,default=2)
    parser.add_argument('--all-records',action='store_true',help='Freeze every supplied record, without stratum subsampling')
    args=parser.parse_args();root=Path(args.output).resolve()
    if args.stage=='freeze':
        print(freeze(root,Path(args.inputs),Path(args.old_config),None if args.all_records else args.per_stratum));return
    config=check_freeze(root)
    if args.stage=='score':
        result=score(root,config);print(dict(complete=result['complete'],samples=result['samples']));return
    reserve(root/(args.stage+'.started'))
    started=time.monotonic();status=dict(status='running',started_at=now())
    save(root/(args.stage+'-status.json'),status)
    try:
        (small if args.stage=='small' else verifier)(root,config)
        status.update(status='completed')
    except BaseException as error:
        status.update(status='failed',error=f'{type(error).__name__}: {error}')
        raise
    finally:
        status.update(finished_at=now(),wall_seconds=time.monotonic()-started)
        save(root/(args.stage+'-status.json'),status)


if __name__=='__main__':
    main()
