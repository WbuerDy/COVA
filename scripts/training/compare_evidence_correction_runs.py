#!/usr/bin/env python3
"""CPU receipt and inclusive sampled-prefix comparison of two independently audited runs."""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from contract_evidence.common.hashing import stream_digest

ROLLOUT_KEYS = frozenset('group trajectory base_episode_id view_seed training_view episode_id variant decisions initial_state final_state diagnostics reward action_tokens queries initial_queries policy_queries decision_count'.split())
DECISION_KEYS = frozenset('index messages prompt_ids prompt_text target_text target_ids state action_ids action_text next_state shifted_action_mask eos_terminated hit_token_limit tool_results old_logprobs reference_logprobs'.split())
LOGPROB_TOLERANCE = 1e-6


def sha256(path):
    return stream_digest(path, chunk_size=1024 * 1024, open_file=Path(path).open)


def read_json(path):
    try:
        result=json.loads(Path(path).read_text(), parse_constant=lambda value: (_ for _ in ()).throw(ValueError('Nonfinite JSON')))
        if not isinstance(result,dict):raise ValueError('Expected JSON object')
        return result
    except (OSError, ValueError) as error:
        raise ValueError(f'Invalid JSON receipt {path}: {error}') from error


def read_jsonl(path):
    try:
        rows = [json.loads(line, parse_constant=lambda value: (_ for _ in ()).throw(ValueError('Nonfinite JSON')))
                for line in Path(path).read_text().splitlines() if line.strip()]
    except (OSError, ValueError) as error:
        raise ValueError(f'Invalid JSONL receipt {path}: {error}') from error
    if any(not isinstance(row, dict) for row in rows):
        raise ValueError(f'Expected JSON objects in {path}')
    return rows


def training_dir(run):
    run = Path(run).resolve()
    return run if (run / 'run.json').is_file() else run / 'training'


def verify_files(directory, hashes):
    if not isinstance(hashes, dict) or not hashes:
        raise ValueError(f'Missing file hashes: {directory}')
    for name, expected in hashes.items():
        path = (Path(directory) / name).resolve()
        if not path.is_relative_to(Path(directory).resolve()) or not path.is_file() or sha256(path) != expected:
            raise ValueError(f'File hash mismatch: {path}')


def verify_receipts(training, required):
    receipts = read_json(training / 'receipt-checksums.json')
    if not isinstance(receipts, dict) or not set(required) <= receipts.keys():
        raise ValueError(f'Missing required receipt hashes: {training}')
    verify_files(training, receipts)
    return receipts


def _load_run(path):
    training = training_dir(path)
    receipts = verify_receipts(training, ['run.json', 'status.json', 'training-views.jsonl',
        'rollout-trajectories.jsonl', 'rl-progress.jsonl', 'evaluation-summary.json'])
    audit = read_json(training.parent / 'completion-audit.json')
    if (audit.get('status') != 'passed' or audit.get('training_success') is not True
            or ('passed' in audit and audit['passed'] is not True)):
        raise ValueError(f'Independent completion audit did not pass: {training}')
    expected = dict(training_dir=str(training.resolve()),
        receipt_checksums_sha256=sha256(training / 'receipt-checksums.json'), run_sha256=sha256(training / 'run.json'))
    if audit.get('binding') != expected:
        raise ValueError(f'Independent completion audit binding mismatch: {training}')
    run, status = read_json(training / 'run.json'), read_json(training / 'status.json')
    if status.get('status') != 'completed' or status.get('stage') != 'training':
        raise ValueError(f'Training not completed: {training}')
    config = run['config']
    if not isinstance(config,dict):
        raise ValueError('Run config must be a JSON object')
    for field in ('predeclared_design', 'source_snapshot'):
        receipt=audit.get(field,{})
        if not isinstance(receipt,dict):
            raise ValueError(f'Independent audit {field} must be a JSON object')
        path=Path(receipt.get('path',''))
        if not path.is_absolute() or not path.is_file() or sha256(path)!=receipt.get('sha256'):
            raise ValueError(f'Independent audit {field} hash binding mismatch')
    snapshot=read_json(audit['source_snapshot']['path'])
    if snapshot.get('predeclared_design_sha256')!=audit['predeclared_design']['sha256']:
        raise ValueError('Frozen source snapshot design binding mismatch')
    if audit.get('data_manifest_sha256')!=run.get('data_manifest_sha256'):
        raise ValueError('Independent audit data manifest binding mismatch')
    for field in ('initial_adapter_files', 'sft_adapter_files', 'reference_adapter_files',
                  'implementation', 'data_files', 'model', 'data_manifest_sha256', 'rl_entry_rng'):
        if not run.get(field):
            raise ValueError(f'Missing common-input receipt: {field}')
        if field!='data_manifest_sha256' and not isinstance(run[field],dict):
            raise ValueError(f'Common-input receipt must be a JSON object: {field}')
    if not isinstance(run.get('sft_control'),dict):
        raise ValueError('SFT control receipt must be a JSON object')
    for name, digest in run['implementation'].items():
        if not Path(name).is_file() or sha256(name) != digest:
            raise ValueError(f'Implementation file mismatch: {name}')
    verify_files(config['init_adapter'], run['initial_adapter_files'])
    verify_files(training / 'adapter-sft', run['sft_adapter_files'])
    verify_files(training / 'adapter-reference', run['reference_adapter_files'])
    tensor = 'adapter_model.safetensors'
    if len({run[field].get(tensor) for field in ('initial_adapter_files','sft_adapter_files','reference_adapter_files')}) != 1 or not run['initial_adapter_files'].get(tensor):
        raise ValueError('Initial parent/SFT/reference tensors differ')
    verify_files(config['data'], {s + '.jsonl': h for s, h in run['data_files'].items()})
    verify_files(config['data'], {'manifest.json': run['data_manifest_sha256']})
    if run.get('sft_restored_exact_after_control') is not True or run.get('sft_control', {}).get('rng_restored_before_rl') is not True:
        raise ValueError('SFT control actor/RNG restore not exact')
    rng=run['rl_entry_rng']
    if not rng.get('cpu_sha256') or not isinstance(rng.get('cuda_sha256'),list) or not rng['cuda_sha256']:
        raise ValueError('Missing RL-entry CPU/CUDA RNG digests')
    rows=read_jsonl(training/'rollout-trajectories.jsonl'); indexed={}
    expected_keys={(g,t) for g in range(1,config['rl_steps']+1) for t in range(config['group_size'])}
    for row in rows:
        if not ROLLOUT_KEYS <= row.keys():raise ValueError('Missing rollout fields')
        key=(row['group'],row['trajectory'])
        if key in indexed:raise ValueError(f'Duplicate sampled record {key}')
        if row['decision_count'] != len(row['decisions']):raise ValueError(f'Decision count mismatch {key}')
        for i,decision in enumerate(row['decisions']):
            if not isinstance(decision,dict) or not DECISION_KEYS <= decision.keys() or decision['index'] != i:
                raise ValueError(f'Missing/invalid decision fields {key}/{i}')
            for field in ('old_logprobs','reference_logprobs'):
                values=decision[field]
                if (not isinstance(values,list) or len(values)!=len(decision['action_ids'])
                    or any(type(x) not in (float,int) or not math.isfinite(x) for x in values)):
                    raise ValueError(f'Invalid saved logprobs {key}/{i}/{field}')
        indexed[key]=row
    if set(indexed)!=expected_keys:raise ValueError('Absent or unexpected group/sample records')
    correction_path=training/'teacher-corrections.jsonl'
    corrections=read_jsonl(correction_path) if correction_path.is_file() else []
    if corrections and correction_path.name not in receipts:raise ValueError('Correction receipts not hashed')
    groups=[r['group'] for r in corrections]
    if groups != sorted(set(groups)) or any(type(g) is not int or not 1<=g<=config['rl_steps'] for g in groups):
        raise ValueError('Invalid/duplicate correction groups')
    count=status['teacher_correction_optimizer_steps']
    if count!=len(corrections) or [r.get('teacher_correction_optimizer_steps') for r in corrections]!=list(range(1,count+1)):
        raise ValueError('Correction count disagrees with actual correction receipts')
    progress=read_jsonl(training/'rl-progress.jsonl')
    if [r.get('group') for r in progress]!=list(range(1,config['rl_steps']+1)):
        raise ValueError('Missing/duplicate progress groups')
    for r in progress:
        if r.get('teacher_correction_optimizer_updated') is not (r['group'] in groups) or r.get('teacher_correction_optimizer_steps')!=sum(g<=r['group'] for g in groups):
            raise ValueError('Correction progress mismatch')
    if status['optimizer_steps']!=sum(status[k] for k in ('sft_optimizer_steps','sft_control_optimizer_steps','rl_optimizer_steps','teacher_correction_optimizer_steps')):
        raise ValueError('Physical optimizer accounting mismatch')
    if status['policy_lineage_optimizer_steps']!=sum(status[k] for k in ('sft_optimizer_steps','rl_optimizer_steps','teacher_correction_optimizer_steps')):
        raise ValueError('Current-run lineage accounting mismatch')
    return dict(training=training,run=run,status=status,rows=indexed,corrections=corrections,
                audit=audit,
                metrics=read_json(training/'evaluation-summary.json'))


def _same_sample(left,right):
    # Every field other than saved per-token logprobs is exact, including tool outcomes.
    left,right=json.loads(json.dumps(left)),json.loads(json.dumps(right))
    for a,b in zip(left['decisions'],right['decisions']):
        for field in ('old_logprobs','reference_logprobs'):
            x,y=a.pop(field),b.pop(field)
            if len(x)!=len(y) or any(abs(p-q)>LOGPROB_TOLERANCE for p,q in zip(x,y)):return False
    return left==right


def compare_runs(baseline_run,candidate_run):
    """Fail closed; metric summaries retain their independently audited denominators."""
    result=dict(paired_valid=False,failures=[],first_correction_group=None,trigger_status='unknown',
                compared_samples=0,accounting={},metrics={},causal_gain_claim=False)
    try:
        baseline,candidate=_load_run(baseline_run),_load_run(candidate_run)
        for label,loaded in (('baseline',baseline),('candidate',candidate)):
            result['accounting'][label]={k:v for k,v in loaded['status'].items() if 'steps' in k}
            result['metrics'][label]=loaded['metrics']
        for field in ('predeclared_design','source_snapshot'):
            if baseline['audit'][field]!=candidate['audit'][field]:
                raise ValueError(f'Independent audit common binding differs: {field}')
        b,c=baseline['run'],candidate['run']
        if b['config'].get('verified_terminal_correction') is not False or c['config'].get('verified_terminal_correction') is not True:
            raise ValueError('Baseline must explicitly disable correction; candidate must explicitly enable it')
        if baseline['corrections']:raise ValueError('Baseline correction count must be zero')
        configs=[{k:v for k,v in run['config'].items() if k not in ('output','verified_terminal_correction')} for run in (b,c)]
        if configs[0]!=configs[1]:raise ValueError('Behavioral configuration differs')
        for field in ('model','data_files','data_manifest_sha256','implementation','initial_adapter_files',
                      'sft_adapter_files','reference_adapter_files','sft_control','rl_entry_rng'):
            if b[field]!=c[field]:raise ValueError(f'Common input differs: {field}')
        if sha256(baseline['training']/'training-views.jsonl')!=sha256(candidate['training']/'training-views.jsonl'):
            raise ValueError('Training-view bytes differ')
        first=candidate['corrections'][0]['group'] if candidate['corrections'] else None
        result.update(first_correction_group=first,trigger_status='triggered' if first else 'untriggered')
        limit=first if first is not None else b['config']['rl_steps']
        for key in sorted(baseline['rows']):
            if key[0]>limit:continue
            if not _same_sample(baseline['rows'][key],candidate['rows'][key]):
                raise ValueError(f'Sampled prefix differs at group/sample {key}')
            result['compared_samples']+=1
        result['paired_valid']=True
    except (ValueError,KeyError,TypeError,OSError) as error:
        result['failures'].append(str(error))
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline_run');parser.add_argument('candidate_run')
    args=parser.parse_args(argv)
    result=compare_runs(args.baseline_run,args.candidate_run)
    print(json.dumps(result,indent=2,allow_nan=False))
    return 0 if result['paired_valid'] else 1


if __name__=='__main__':sys.exit(main())
