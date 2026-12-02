#!/usr/bin/env python3
"""Freeze and run one registered evidence-only development comparison.

Preparation is CPU-only: --freeze --output DIR [--baseline DIR] [--old-full DIR].
Launch the resulting code_snapshot/scripts/experiments/run_smartbugs_evidence.py with
--config DIR/config.json. Its supervisor launches exactly one durable worker.
There is no resume, sample retry, direct-source inference, or model cleanup.
An explicit continuation policy isolates terminal sample failures, preserving
unknown accounting and excluding invalid predictions from classification.
"""
import argparse
from collections import Counter
import copy
from functools import partial
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
import traceback

CODE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(CODE))

from scripts import script_sources
from contract_evidence.common.hashing import stream_digest
from contract_evidence.common.paths import package_sources, script_path
from contract_evidence.baselines.direct_baseline import PRINCIPAL_LABEL_POLICY, source_material_sha256
from contract_evidence.evaluations.evaluation import evaluate, evaluate_label_sets, inference_coverage
from contract_evidence.common.schema import digest, validate_labels, validate_temperature
from scripts.runtime import owned_processes as owners
from scripts.experiments.run_paired_experiment import (execute_once, inference_input, ledger_cost, now,
    pair_outcomes, read, require_validated_inference, save, validate_rows)

DATASET = 'SmartBugs-curated'
DATASETS = {name: dict(name=name, count=count, label_sets=label_sets) for name, count, label_sets in (
    ('SmartBugs-curated', 143, False), ('SolidiFI-benchmark', 350, False),
    ('DAppSCAN', 59, True), ('ZKP_contract', 225, False))}
DEFAULT_BASELINE = CODE/'experiment_results/paired-14b-96k-v2-20261030-150344'
FIXED = dict(model='Qwen2.5-14B-Instruct', context_window=98304,
             max_output_tokens=4096, total_budget=1048576, temperature=1, server_seed=42)
DEFAULT_MODEL_PROFILE = 'qwen3.6-27b-fp8'
ELSA_EVALUATION_POLICY = 'elsa_supported_family_v1'
MODEL_PROFILES = {
    'qwen2.5-14b': dict(model='Qwen2.5-14B-Instruct',
        model_path='/data/d2026dy/Workspaces/ELSA/.models/Qwen2.5-14B-Instruct',
        api_base='http://127.0.0.1:8114/v1'),
    'qwen3.6-27b-fp8': dict(model='Qwen3.6-27B-FP8',
        model_path='/data/d2026dy/Workspaces/model/Qwen3.6-27B-FP8',
        api_base='http://127.0.0.1:8127/v1', max_output_tokens=8192, timeout=1200,
        thinking_token_budget=2048),
}
IDENTITY_FIELDS = ('model', 'model_path', 'api_base', 'context_window', 'max_output_tokens',
                   'total_budget', 'tokenizer_sha256', 'temperature', 'server_seed')
ZERO_CALL_REASONS = frozenset(('no_candidate_evidence', 'joint_output_capacity_exceeded',
    'evidence_request_exceeds_context', 'evidence_request_exceeds_budget'))


def sha256(path):
    return stream_digest(path, chunk_size=8 * 1024 * 1024, open_file=Path(path).open)


def selected_dataset(config):
    datasets = config.get('datasets')
    if (not isinstance(datasets, list) or len(datasets) != 1 or not isinstance(datasets[0], dict)
            or datasets[0] != DATASETS.get(datasets[0].get('name'))
            or type(datasets[0].get('count')) is not int
            or type(datasets[0].get('label_sets')) is not bool):
        raise ValueError('Exactly one registered dataset is required: '+', '.join(DATASETS))
    return datasets[0]


def validate_config(config):
    validate_temperature(config.get('temperature', 0))
    selected_dataset(config)
    if config.get('mode') != 'evidence_only' or config.get('old_predictions_reused') is not False:
        raise ValueError('Fresh evidence_only outputs are required')
    profile_name = config.get('model_profile')
    if profile_name is not None and profile_name not in MODEL_PROFILES:
        raise ValueError('Unknown registered model profile: '+str(profile_name))
    profile = MODEL_PROFILES.get(profile_name)
    settings = dict(FIXED, **(profile or {}))
    for field, value in settings.items():
        if config.get(field) != value:
            raise ValueError('Fixed experiment setting differs: '+field)
    if profile is None and config.get('api_base') != 'http://127.0.0.1:8114/v1':
        raise ValueError('This experiment uses the existing service on port8114')
    if profile is not None and 'service' in config:
        validate_profile_service(config)
    if config.get('control_semantic_policy', 'require_match') not in ('require_match', 'record_and_continue'):
        raise ValueError('Unknown semantic control policy')
    if config.get('sample_failure_policy', 'fail_fast') not in ('fail_fast', 'record_and_continue'):
        raise ValueError('Unknown sample failure policy')
    if config.get('output_policy') not in (None, 'principal_family_v1', 'supported_families_v1'):
        raise ValueError('Unknown output policy')
    if config.get('evaluation_policy') not in (None, ELSA_EVALUATION_POLICY):
        raise ValueError('Unknown evaluation policy')
    if (config.get('evaluation_policy') == ELSA_EVALUATION_POLICY
            and config.get('output_policy') not in ('principal_family_v1', 'supported_families_v1')):
        raise ValueError('ELSA family evaluation requires an explicit family output policy')
    if config.get('input_encoding') is not None:
        from contract_evidence.evidence.model.evidence_encoding import POLICY
        if (config['input_encoding'] != POLICY or config.get('reasoning_method') != 'grounded_evidence_v2'
                or config.get('execution_steps') is not True):
            raise ValueError('Input encoding requires the grounded evidence protocol')
    if config.get('output_policy') in ('principal_family_v1', 'supported_families_v1'):
        from contract_evidence.common.taxonomy import family_policy_metadata
        full = config['output_policy'] == 'supported_families_v1'
        if selected_dataset(config)['name'] != DATASET or config.get('full_report') is not full:
            raise ValueError('Family output policy disagrees with full-report execution')
        if full and (config.get('reasoning_method') != 'grounded_evidence_v2'
                     or config.get('execution_steps') is not True):
            raise ValueError('Supported-family output requires grounded full-report checks')
        family_policy_metadata(config.get('family_policy'))
        validate_labels(config.get('evaluation_labels'))


def validate_profile_service(config):
    """Bind the recorded process command to the selected experiment identity."""
    service = config['service']
    argv = service.get('argv', [])
    base = config['api_base'].removesuffix('/v1')
    if (service.get('base') != base or service.get('model') != config['model']
            or service.get('context_window') != config['context_window']
            or 'serve' not in argv or argv[argv.index('serve')+1:argv.index('serve')+2] != [config['model_path']]):
        raise ValueError('Service model identity differs from registered profile')
    expected = {'--served-model-name': config['model'], '--host': '127.0.0.1',
                '--port': base.rsplit(':', 1)[1], '--max-model-len': str(config['context_window']),
                '--seed': str(config['server_seed'])}
    for option, value in expected.items():
        if argv.count(option) != 1 or argv[argv.index(option)+1:argv.index(option)+2] != [value]:
            raise ValueError('Service command differs from registered profile: '+option)


def capture_profile_service(config, pid, metadata):
    """Record the existing owned service; never start or change model runtime."""
    if pid is None:
        raise ValueError('A registered model freeze requires --service-pid; historical service identity is not reusable')
    if metadata is None:
        raise ValueError('A registered model freeze requires --service-metadata with weights-verification.json')
    weights = read(Path(metadata)/'weights-verification.json')
    path = Path(config['model_path'])
    if (weights.get('all_verified') is not True or weights.get('model_path') != str(path)
            or not weights.get('files')):
        raise ValueError('Model weight verification differs from registered profile')
    verified = {}
    for item in weights['files']:
        name = item.get('file', '')
        if (Path(name).name != name or item.get('matches_manifest') is not True
                or len(item.get('sha256', '')) != 64 or not (path/name).is_file()
                or (path/name).stat().st_size != item.get('bytes')
                or sha256(path/name) != item['sha256']):
            raise ValueError('Invalid verified model artifact: '+name)
        verified[name] = item
    weight_index = read(path/'model.safetensors.index.json')
    if not set(weight_index['weight_map'].values()) <= set(verified):
        raise ValueError('Model verification lacks weight shards')
    current = owners.identity(pid)
    config['service'] = dict(pid=pid, start_ticks=current['start_ticks'], argv=current['cmdline'],
        base=config['api_base'].removesuffix('/v1'), model=config['model'], context_window=config['context_window'])
    validate_profile_service(config)
    adopted = owners.adopt(config['service'])
    if adopted['start_ticks'] != current['start_ticks']:
        raise ValueError('Service process lifetime changed during preparation')
    return dict(server_config=dict(argv=current['cmdline'], model=config['model'],
                    model_path=config['model_path'], api_base=config['api_base'], context_window=config['context_window']),
                server_launch=dict(pid=pid, argv=current['cmdline']),
                server_identity=dict(identity=current), weights_verification=weights)


def load_inputs(out, config):
    validate_config(config)
    dataset = selected_dataset(config)
    records = read(out/'inputs'/dataset['name']/'records.json')
    labels = validate_labels(read(out/'inputs'/dataset['name']/'labels.json'))
    if len(records) != dataset['count'] or len({row['id'] for row in records}) != dataset['count']:
        raise ValueError(f"Exactly{dataset['count']} unique {dataset['name']} records are required")
    if dataset['label_sets']:
        evaluate_label_sets(records, [], labels)  # Validate authoritative sets without flattening them.
    elif any(row.get('truth') not in labels for row in records):
        raise ValueError('Every record requires a configured truth label')
    for record in records:
        inference_input(record)
    if config.get('family_policy') is not None:
        from contract_evidence.common.taxonomy import expand_native_labels
        if config.get('evaluation_labels') != labels:
            raise ValueError('Evaluation labels differ from frozen original labels')
        labels = expand_native_labels(labels, family_policy=config['family_policy'])
    return records, labels


def initial_row(record, labels, config):
    return dict(mode='evidence_only', model=config['model'], temperature=validate_temperature(config.get('temperature', 0)),
        source_material_sha256=source_material_sha256(record), labels_sha256=digest(labels),
        label_policy_sha256=digest(PRINCIPAL_LABEL_POLICY), tokenizer_sha256=config['tokenizer_sha256'],
        output_limit=config['max_output_tokens'],
        budget=dict(limit=config['total_budget'], context_window=config['context_window']),
        upstream_cost=dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)),
        **({key: config[key] for key in ('thinking_token_budget','input_encoding') if key in config}))


def zero_call_accounting(row):
    return (type(row.get('calls')) is int and row['calls'] == 0 and row.get('ledger') == []
            and row.get('usage') == dict(input_tokens=0, output_tokens=0)
            and row.get('prediction') is None)


def require_matching_preflight(row, proof, packet_hash, *, terminal=False):
    if validate_temperature(row.get('temperature', 0)) != validate_temperature(proof.get('temperature', 0)):
        raise RuntimeError('Runtime temperature differs from frozen preflight: '+row['id'])
    if packet_hash != proof['packet_sha256']:
        raise RuntimeError('Evidence packet differs from frozen preflight: '+row['id'])
    for field in ('input_tokens', 'planned_calls', 'max_supplement_rounds', 'output_transport','protocol_version','supplement_policy',
                  'full_report','candidate_discovery','thinking_token_budget','input_encoding','assessment_policy'):
        if row.get(field) != proof.get(field):
            raise RuntimeError('Runtime '+field+' differs from frozen preflight: '+row['id'])
    if digest(row.get('messages')) != proof.get('messages_sha256'):
        raise RuntimeError('Runtime messages differ from frozen preflight: '+row['id'])
    if row.get('request_plan_sha256') != proof.get('request_plan_sha256'):
        raise RuntimeError('Runtime group plan differs from frozen preflight: '+row['id'])
    if proof.get('reason') in ZERO_CALL_REASONS:
        if (row.get('reason') != proof['reason'] or row.get('status') != 'incomplete'
                or not zero_call_accounting(row)):
            raise RuntimeError('Runtime zero-call outcome differs from frozen preflight: '+row['id'])
    elif terminal and row.get('calls') == 0:
        raise RuntimeError('Unexpected zero-call outcome; no matching frozen preflight: '+row['id'])


def require_validated_evidence(row, model, proof=None, *, failure_policy='fail_fast'):
    """Keep frozen identities strict while optionally isolating failed receipts."""
    if failure_policy not in ('fail_fast', 'record_and_continue'):
        raise ValueError('Unknown sample failure policy')
    # Preparation exceptions with no requests have no model boundary to certify.
    if (failure_policy == 'record_and_continue' and row.get('exception_traceback')
            and row.get('execution_state') == 'terminal' and row.get('status') == 'failed'
            and zero_call_accounting(row) and row.get('evidence_packet') is None):
        row['sample_failure'] = dict(stage='preparation', error=row.get('reason'),
                                     validated_inference=False, uncertain_call_retried=False)
        return
    if proof is not None:
        require_matching_preflight(row, proof, digest(row.get('evidence_packet')), terminal=True)
    try:
        _require_validated_evidence(row, model, proof=proof)
    except RuntimeError as error:
        if failure_policy != 'record_and_continue':
            raise
        row['sample_failure'] = dict(stage='response_validation', error=str(error),
                                     validated_inference=False, uncertain_call_retried=False,
                                     original_status=row.get('status'))
        if row.get('prediction') is not None:
            row['sample_failure']['rejected_prediction'] = copy.deepcopy(row['prediction'])
        row.update(status='failed', prediction=None)


def _require_validated_evidence(row, model, proof=None):
    """Known zero-call absence is coverage loss; every actual response is checked."""
    if row.get('exception_traceback'):
        raise RuntimeError('Unexpected inference exception; automatic continuation forbidden: '+row['id'])
    entries = row.get('ledger', [])
    if proof is not None:
        require_matching_preflight(row, proof, digest(row.get('evidence_packet')), terminal=True)
    if (row.get('mode') == 'evidence_only' and row.get('status') == 'incomplete'
            and row.get('reason') in ZERO_CALL_REASONS and zero_call_accounting(row)):
        if proof is not None or row['reason'] == 'no_candidate_evidence':
            return
    if type(row.get('calls')) is not int or row['calls'] != len(entries):
        raise RuntimeError('Unvalidated request accounting; automatic continuation forbidden')
    require_validated_inference(row, model)
    actual = {key: sum(entry['usage'][key] for entry in entries)
              for key in ('input_tokens', 'output_tokens')}
    if row.get('usage') != actual:
        raise RuntimeError('Response usage metadata differs from aggregate accounting')


def call_evidence(record, labels, tokenizer, config, dry_run=False, on_progress=None):
    from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
    local_input = inference_input(record)
    # This is a local source-bound analyzer artifact, not a prompt field.
    # Its projector validates provenance and emits only fixed-vocabulary facts.
    for name in ('static_confirmation','arithmetic_confirmation','reentry_confirmation'):
        if name in record:
            local_input[name] = copy.deepcopy(record[name])
    return analyze_evidence(local_input, tokenizer=tokenizer, labels=labels,
        model=config['model'], api_base=config['api_base'], total_budget=config['total_budget'],
        context_window=config['context_window'], max_output_tokens=config['max_output_tokens'],
        timeout=config['timeout'], temperature=validate_temperature(config.get('temperature', 0)),
        dry_run=dry_run, on_progress=on_progress,compact_output=True,
        execution_steps=config.get('execution_steps',False),reasoning_method=config.get('reasoning_method'),
        full_report=config.get('full_report',False),candidate_discovery=config.get('candidate_discovery'),
        thinking_token_budget=config.get('thinking_token_budget'),input_encoding=config.get('input_encoding'),
        assessment_policy=config.get('assessment_policy'))


def _legacy_model_boundary(row, labels):
    """Independently check the prepared packet and exact initial model envelope."""
    from contract_evidence.evidence.model.evidence_packet import validate_packet
    from contract_evidence.evidence.runtime.evidence_inference import INSTRUCTION, response_format, _FEEDBACK_CODES
    packet = row.get('evidence_packet')
    validate_packet(packet)
    if (row.get('planned_calls') != int(bool(packet['candidates']))
            or row.get('reason') == 'no_candidate_evidence' and packet['candidates']):
        raise ValueError('Planned inference does not match candidate evidence coverage')
    messages = row.get('messages')
    if (not isinstance(messages, list) or len(messages) != 2
            or messages[0] != dict(role='system', content=INSTRUCTION)
            or set(messages[1]) != {'role', 'content'} or messages[1]['role'] != 'user'):
        raise ValueError('Evidence-only model envelope differs from the allowlisted protocol')
    expected = dict(labels=labels, label_policy=PRINCIPAL_LABEL_POLICY, evidence=packet)
    if json.loads(messages[1]['content']) != expected:
        raise ValueError('Unexpected model-bound fields or source/truth leakage')
    grammar = response_format(packet, labels)
    if row.get('response_format') != grammar:
        raise ValueError('Unexpected model-bound response schema')
    for index, entry in enumerate(row.get('ledger', [])):
        request_messages = entry.get('messages')
        envelope = dict(expected)
        if index:
            if not isinstance(request_messages, list) or len(request_messages) != 2:
                raise ValueError('Unexpected model-bound correction envelope')
            feedback = json.loads(request_messages[1]['content']).get('protocol_feedback')
            if feedback not in _FEEDBACK_CODES | {'invalid_json_reassess_joint_response'}:
                raise ValueError('Unexpected model-bound correction feedback')
            envelope['protocol_feedback'] = feedback
        if (not isinstance(request_messages, list) or len(request_messages) != 2
                or request_messages[0] != messages[0]
                or set(request_messages[1]) != {'role', 'content'}
                or request_messages[1]['role'] != 'user'
                or json.loads(request_messages[1]['content']) != envelope
                or entry.get('response_format') != grammar):
            raise ValueError('Unexpected model-bound correction/request data')
    return digest(packet)


def validate_request_plan(row, config):
    """Check complete coverage, per-group limits and aggregate reservation arithmetic."""
    plan = row.get('request_plan')
    if not isinstance(plan, dict) or digest(plan) != row.get('request_plan_sha256'):
        raise ValueError('Invalid evidence request plan hash')
    from contract_evidence.verification.effects.evidence_random_outcome import check_policy
    assessment_policy=row.get('assessment_policy')
    check_policy(assessment_policy)
    if plan.get('assessment_policy') != assessment_policy:
        raise ValueError('Assessment policy differs from request plan')
    if 'assessment_policy' in config and config['assessment_policy'] != assessment_policy:
        raise ValueError('Assessment policy differs from frozen policy')
    encoding = config.get('input_encoding')
    if (encoding not in (None, 'shared_structures_v1') or row.get('input_encoding') != encoding
            or plan.get('input_encoding') != encoding):
        raise ValueError('Input encoding differs from frozen request policy')
    packed = encoding is not None
    if (plan.get('packing_policy') != ('dependency_overlap_v1' if packed else None)
            or plan.get('selection_capacity_policy') != ('context_bound_v1' if packed else None)):
        raise ValueError('Dependency packing differs from frozen input policy')
    ids = plan.get('candidate_ids')
    groups = plan.get('groups')
    if (plan.get('version') not in (1,2,3,4) or not isinstance(ids, list)
            or any(not isinstance(key, str) for key in ids) or len(ids) != len(set(ids))
            or not isinstance(groups, list) or plan.get('full_input_tokens') != row.get('input_tokens')
            or plan.get('planned_calls') != row.get('planned_calls')):
        raise ValueError('Invalid evidence request plan candidate identity')
    output = config['max_output_tokens']
    thinking = config.get('thinking_token_budget')
    if thinking is not None and (type(thinking) is not int or not 0 <= thinking < output):
        raise ValueError('Invalid thinking token budget')
    answer_output = output - (thinking or 0)
    if (row.get('thinking_token_budget') != thinking or plan.get('thinking_token_budget') != thinking
            or thinking is not None and plan.get('answer_output_tokens') != answer_output
            or thinking is None and 'answer_output_tokens' in plan):
        raise ValueError('Thinking reservation differs from frozen request policy')
    per_candidate=plan.get('candidate_output_tokens',112)
    if plan.get('version')==3 and plan.get('reserve_selection') is not True:
        raise ValueError('Invalid selection reservation policy')
    if (plan.get('version')==4) != (row.get('full_report') is True):
        raise ValueError('Full report request plan policy mismatch')
    if plan.get('version')==4 and (plan.get('select_principal') is not False or plan.get('reserve_selection') is not False):
        raise ValueError('Full reports cannot reserve principal selection')
    if type(per_candidate) is not int or per_candidate<=0:raise ValueError('Invalid candidate output reserve')
    seen = []
    for group in groups:
        keys = group.get('candidate_ids')
        tokens = group.get('input_tokens')
        if (not isinstance(keys, list) or not keys or any(key not in ids for key in keys)
                or type(tokens) is not int or tokens < 0
                or len(keys)*per_candidate+256 > answer_output or tokens+output > config['context_window']
                or not group.get('packet_sha256') or not group.get('messages_sha256')):
            raise ValueError('Invalid evidence group capacity or identity')
        seen.extend(keys)
    if len(seen) != len(set(seen)) or not packed and seen != ids[:len(seen)]:
        raise ValueError('Duplicate or reordered evidence group coverage')
    reason = plan.get('blocked_reason')
    blocked = plan.get('blocked_candidate_ids')
    if reason in ('joint_output_capacity_exceeded', 'evidence_request_exceeds_context'):
        if (not ids or not blocked or any(key not in ids for key in blocked)
                or any(plan.get(key) != 0 for key in ('initial_input_tokens',
                    'selection_reserve_tokens', 'required_tokens', 'planned_calls'))):
            raise ValueError('Invalid blocked evidence plan')
        if reason == 'joint_output_capacity_exceeded':
            if answer_output >= per_candidate+256 or groups or blocked != ids:
                raise ValueError('Invalid minimum output capacity failure')
        elif (type(plan.get('blocked_input_tokens')) is not int
                or plan['blocked_input_tokens']+output <= config['context_window']
                or len(blocked) != 1 or blocked[0] in seen
                or not packed and blocked[0] != ids[len(seen)]):
            raise ValueError('Invalid indivisible evidence context failure')
    else:
        if (set(seen) != set(ids) if packed else seen != ids) or blocked:
            raise ValueError('Incomplete evidence group coverage')
        count = len(groups)
        initial = sum(g['input_tokens'] for g in groups)
        needs_selection=plan.get('version')!=4 and (count>1 or plan.get('reserve_selection',False) and len(ids)>1)
        reserve = row['input_tokens']+(count+1)*output if needs_selection else 0
        if packed:
            reserve = min(config['context_window'], reserve)
        required = initial+count*output+reserve
        if (plan.get('initial_input_tokens') != initial or plan.get('selection_reserve_tokens') != reserve
                or plan.get('required_tokens') != required or row['planned_calls'] != count+int(needs_selection)
                or reason != ('evidence_request_exceeds_budget' if required > config['total_budget'] else None)):
            raise ValueError('Invalid aggregate evidence plan accounting')
    return plan


def validate_model_boundary(row, labels, record=None, cache=None):
    """Gate every full, grouped and selection envelope before transport."""
    from contract_evidence.verification.effects.evidence_random_outcome import check_policy
    assessment_policy=row.get('assessment_policy')
    check_policy(assessment_policy)
    if assessment_policy is not None and row.get('protocol_version') != 7:
        raise ValueError('Assessment policy requires the grounded evidence protocol')
    temperature = validate_temperature(row.get('temperature', 0))
    input_encoding = row.get('input_encoding')
    if input_encoding is not None and (input_encoding != 'shared_structures_v1' or row.get('protocol_version') != 7):
        raise ValueError('Input encoding requires the grounded evidence protocol')
    if row.get('full_report') is not None and row.get('full_report') is not True:
        raise ValueError('Invalid full-report policy')
    if (row.get('request_plan',{}).get('version')==4) != (row.get('full_report') is True):
        raise ValueError('Full report request plan policy mismatch')
    entries = row.get('ledger', [])
    for index, entry in enumerate(entries):
        if validate_temperature(entry.get('temperature', 0)) != temperature:
            raise ValueError('Evidence ledger temperature mismatch')
        expected_thinking = row.get('thinking_token_budget')
        if entry.get('recovery_reason') is not None:
            previous = entries[index-1] if index else {}
            response = previous.get('response') or {}
            choices = response.get('choices') or []
            content = (choices[0].get('message') or {}).get('content') if len(choices) == 1 else object()
            empty = content is None or isinstance(content, str) and not content.strip()
            if (entry['recovery_reason'] != 'empty_final_response' or not index or not empty
                    or len(choices) != 1 or choices[0].get('finish_reason') != 'stop'
                    or previous.get('validation_error') != 'empty_final_response'
                    or previous.get('status') != 'invalid_semantic_response'
                    or previous.get('recovery_reason') is not None
                    or any(entry.get(k) != previous.get(k) for k in
                           ('group_index', 'evidence_version', 'supplement_round', 'response_format'))
                    or inference_coverage([dict(row, ledger=[previous])], row['model'])['validated_response_samples'] != 1
                    or json.loads(entry['messages'][1]['content']).get('protocol_feedback') != 'empty_final_response'):
                raise ValueError('Unverified empty-final recovery override')
            if expected_thinking is not None:
                expected_thinking = 0
        if entry.get('thinking_token_budget') != expected_thinking:
            raise ValueError('Evidence ledger thinking token budget mismatch')
    if 'request_plan' not in row:
        if row.get('protocol_version',0) >= 2:
            raise ValueError('Missing evidence group plan')
        return _legacy_model_boundary(row, labels)
    from contract_evidence.evidence.model.evidence_packet import validate_packet
    from contract_evidence.evidence.model.evidence_groups import select_packet, render
    from contract_evidence.evidence.runtime.evidence_supplement import review_candidate_ids, _memo
    from contract_evidence.evidence.runtime.evidence_inference import (INSTRUCTION, SELECT_INSTRUCTION,
        response_format, selection_format, selection_data, output_constraint, _FEEDBACK_CODES)
    packet = row.get('evidence_packet')
    _memo(cache, 'valid_packet', packet, lambda: validate_packet(packet))
    request_gaps=row.get('protocol_version',0)>=3
    from contract_evidence.evidence.protocol import evidence_steps
    from contract_evidence.evidence.runtime import evidence_selection
    if row.get('protocol_version')==4:
        from contract_evidence.evidence.protocol import evidence_steps_v4 as evidence_steps
    review_render=render
    if row.get('protocol_version')==6:
        from contract_evidence.evidence.protocol import evidence_reasoning as evidence_steps
        review_render=evidence_steps.render
    if row.get('protocol_version')==7:
        from contract_evidence.evidence.protocol import evidence_grounded as evidence_steps
        review_render=partial(evidence_steps.render, input_encoding=input_encoding, assessment_policy=assessment_policy)
        selection_data=partial(evidence_steps.selection_data, assessment_policy=assessment_policy)
    execution_steps=row.get('protocol_version',0) in (4,5,6,7)
    readable=execution_steps and row.get('protocol_version')!=7
    from contract_evidence.evidence.model.evidence_groups import encode_envelope
    policy_args={'assessment_policy':assessment_policy} if row.get('protocol_version')==7 else {}
    review_instruction=_memo(cache, 'review_instruction', [row.get('protocol_version'), assessment_policy, packet],
        lambda: evidence_steps.instruction(packet,**policy_args) if execution_steps else INSTRUCTION)
    review_format=partial(evidence_steps.response_format,**policy_args) if execution_steps else lambda p,l:response_format(p,l,request_gaps=request_gaps)
    def envelope(view):
        return _memo(cache, 'review_envelope', [row.get('protocol_version'), assessment_policy, input_encoding, view, labels, review_instruction],
            lambda: (review_render(view, labels, review_instruction, execution_order=execution_steps),
                     review_format(view, labels)))
    versions=[packet]
    if request_gaps:
        from contract_evidence.evidence.runtime.evidence_supplement import validate_versions
        versions=validate_versions(row,labels,record,cache=cache)
    plan = validate_request_plan(row, dict(max_output_tokens=row['output_limit'],
        context_window=row['budget']['context_window'], total_budget=row['budget']['limit'],
        thinking_token_budget=row.get('thinking_token_budget'),input_encoding=input_encoding,assessment_policy=assessment_policy))
    if assessment_policy is not None and plan['candidate_output_tokens'] != evidence_steps.output_reserve(
            packet,assessment_policy=assessment_policy):
        raise ValueError('Assessment output reservation differs from policy')
    full_messages, full_grammar = envelope(packet)
    if (set(plan['candidate_ids']) != {c['id'] for c in packet['candidates']}
            or row.get('messages') != full_messages or row.get('response_format') != full_grammar):
        raise ValueError('Unexpected model-bound full evidence envelope or candidate coverage')
    if row.get('selection_policy') is not None:
        from contract_evidence.evidence.runtime import evidence_selection_comparison as comparison
        if (row.get('protocol_version')!=7 or row['selection_policy']!=comparison.POLICY
                or row.get('full_report') is True):
            raise ValueError('Unknown or incompatible selection policy')
        full_checks=row.get('checks',[])
        categories={c['id']:c['category'] for c in versions[-1]['candidates']}
        if len({categories[c['candidate_id']] for c in full_checks if c['verdict']=='supported'})<2:
            raise ValueError('Comparison policy without multi-category principal selection')
        _,capacity_schema,_=_memo(cache,'comparison_contract',
            [versions[-1],full_checks,labels,row['selection_policy'],assessment_policy],
            lambda: comparison.request_contract(versions[-1],full_checks,labels,assessment_policy=assessment_policy))
        required=comparison.capacity(capacity_schema,row['output_limit'],row.get('thinking_token_budget'))
        if row.get('selection_capacity')!=required:
            raise ValueError('Invalid selection output capacity')
        if required['required_output_tokens']>row['output_limit']:
            if (row.get('reason')!='selection_output_capacity_exceeded' or row.get('status')!='incomplete'
                    or any(e.get('group_index') is None for e in row.get('ledger',[]))):
                raise ValueError('Selection output capacity was not enforced')
    elif 'selection_capacity' in row:
        raise ValueError('Selection capacity without comparison policy')
    envelopes = []
    for group in plan['groups']:
        subset = select_packet(packet, group['candidate_ids'])
        messages, grammar = envelope(subset)
        if digest(subset) != group['packet_sha256'] or digest(messages) != group['messages_sha256']:
            raise ValueError('Evidence group differs from its plan')
        envelopes.append((messages, grammar))
    attempts = {}
    for entry in row.get('ledger', []):
        index = entry.get('group_index')
        version=entry.get('evidence_version',0);round_number=entry.get('supplement_round',0)
        if (type(version) is not int or not 0<=version<len(versions) or type(round_number) is not int
                or not 0<=round_number<=row.get('max_supplement_rounds',0)):
            raise ValueError('Unknown supplement evidence version or round')
        current_packet=versions[version]
        if index is None:
            if row.get('selection_policy') is not None:
                from contract_evidence.evidence.runtime import evidence_selection_comparison as comparison
                if row.get('protocol_version')!=7 or row['selection_policy']!=comparison.POLICY:
                    raise ValueError('Unknown selection policy')
                selection,grammar,selection_instruction=_memo(cache,'comparison_contract',
                    [current_packet,row.get('checks',[]),labels,row['selection_policy'],assessment_policy],
                    lambda: comparison.request_contract(current_packet,row.get('checks',[]),labels,assessment_policy=assessment_policy))
                required=comparison.capacity(grammar,row['output_limit'],row.get('thinking_token_budget'))
                if row.get('selection_capacity')!=required or required['required_output_tokens']>row['output_limit']:
                    raise ValueError('Invalid selection output capacity')
            else:
                selection = _memo(cache, 'selection_data',
                    [row.get('protocol_version'), assessment_policy, current_packet, row.get('checks', []), labels],
                    lambda: selection_data(current_packet, row.get('checks', []), labels))
                selection_instruction=evidence_selection.INSTRUCTION if row.get('protocol_version') in (5,6,7) else SELECT_INSTRUCTION
                grammar = (evidence_selection.response_format(current_packet,labels,row.get('checks',[]))
                           if row.get('protocol_version') in (5,6,7) else selection_format(current_packet, labels))
            expected = [dict(role='system', content=selection_instruction),
                        dict(role='user', content=encode_envelope(selection,readable=readable,input_encoding=input_encoding))]
            phase = 'selection'
        elif type(index) is int and 0 <= index < len(envelopes):
            if round_number:
                if not version or any(r['candidate_id'] not in plan['groups'][index]['candidate_ids']
                                      for r in row['evidence_versions'][version]['requests']):
                    raise ValueError('Supplement version belongs to another group')
                subset=select_packet(current_packet,review_candidate_ids(row,index,version,round_number))
                expected,grammar=envelope(subset)
                phase='supplement_evidence'
            else:
                if version:raise ValueError('Initial group must use initial evidence')
                expected, grammar = copy.deepcopy(envelopes[index])
                phase = 'joint_evidence' if len(envelopes) == 1 else 'group_evidence'
        else:
            raise ValueError('Unknown evidence group in request')
        attempt = attempts.get((index,round_number), 0)
        attempts[index,round_number] = attempt+1
        if attempt > 1:
            raise ValueError('Too many evidence correction attempts')
        if attempt:
            phase = phase.replace('evidence', 'correction') if 'evidence' in phase else 'selection_correction'
            actual = entry.get('messages')
            if not isinstance(actual, list) or len(actual) != 2:
                raise ValueError('Invalid evidence correction envelope')
            feedback = json.loads(actual[1]['content']).get('protocol_feedback')
            if feedback not in _FEEDBACK_CODES | {'invalid_json_reassess_joint_response'}:
                raise ValueError('Unexpected evidence correction feedback')
            data = json.loads(expected[1]['content']); data['protocol_feedback'] = feedback
            expected[1]['content'] = encode_envelope(data,readable=readable,input_encoding=input_encoding)
        if entry.get('phase') != phase or entry.get('messages') != expected or entry.get('response_format') != grammar:
            raise ValueError('Unexpected model-bound grouped request data')
        if request_gaps:
            wire=output_constraint(grammar,row.get('output_transport','json_schema'))
            payload=dict(model=row['model'],messages=expected,max_tokens=row['output_limit'],temperature=temperature,**wire)
            if entry.get('thinking_token_budget') is not None:
                payload['thinking_token_budget'] = entry['thinking_token_budget']
            if entry.get('wire_format')!=wire or entry.get('request_sha256')!=digest(payload):
                raise ValueError('Actual output grammar or payload differs from validated schema')
    if request_gaps:
        from contract_evidence.evidence.runtime.evidence_supplement import validate_history
        validate_history(row,labels,cache=cache)
    return digest(packet)


def execute_evidence(path, record, labels, tokenizer, config, proof=None):
    """Gate every publication before transport; preserve its pending state first."""
    def analyze(callback):
        from contract_evidence.evidence.runtime.evidence_supplement import EvidenceCache
        cache = EvidenceCache()
        def guarded_publish(row):
            callback(row)
            packet_hash = validate_model_boundary(row, labels,record=record,cache=cache)
            if proof is not None:
                require_matching_preflight(row, proof, packet_hash)
        result = call_evidence(record, labels, tokenizer, config, on_progress=guarded_publish)
        validate_model_boundary(result, labels, record=record)  # Independent terminal audit.
        return result
    options = ({'allow_unknown_usage': True}
               if config.get('sample_failure_policy') == 'record_and_continue' else {})
    return execute_once(path, record['id'], analyze, initial_row(record, labels, config), **options)


def code_hashes():
    paths = [*package_sources(CODE), *script_sources(CODE)]
    return {str(path.relative_to(CODE)): sha256(path) for path in paths}


def protocol(config):
    value=dict({key: config[key] for key in (*IDENTITY_FIELDS, 'mode', 'datasets')},
                control_semantic_policy=config.get('control_semantic_policy', 'require_match'),
                execution_steps=config.get('execution_steps',False))
    if config.get('reasoning_method') is not None:value['reasoning_method']=config['reasoning_method']
    for key in ('full_report','candidate_discovery','family_policy','evaluation_labels','thinking_token_budget',
                'output_policy','evaluation_policy','sample_failure_policy','input_encoding'):
        if key in config:value[key]=copy.deepcopy(config[key])
    return value


def input_hashes(out, config):
    return {name: sha256(out/'inputs'/selected_dataset(config)['name']/name)
            for name in ('records.json', 'labels.json')}


def validate_preflight_row(row, config):
    """Recognize only deterministic outcomes, in the inference engine's gate order."""
    count, tokens = row.get('candidate_count'), row.get('input_tokens')
    if (row.get('mode') != 'evidence_only' or not zero_call_accounting(row)
            or type(count) is not int or count < 0 or type(tokens) is not int or tokens < 0
            or type(row.get('planned_calls')) is not int):
        raise ValueError('Unaccountable preflight row')
    if 'request_plan' in row:
        plan = validate_request_plan(row, config)
        if count != len(plan['candidate_ids']):
            raise ValueError('Preflight candidate count differs from plan')
        reason = plan['blocked_reason'] or ('no_model_calls' if count else 'no_candidate_evidence')
        status = 'incomplete' if plan['blocked_reason'] else 'prepared'
        if row.get('reason') != reason or row.get('status') != status:
            raise ValueError('Preflight outcome differs from group plan')
        return
    if row['planned_calls'] != int(bool(count)):
        raise ValueError('Invalid legacy planned calls')
    reason, status = 'no_model_calls', 'prepared'
    if not count:
        reason = 'no_candidate_evidence'
    elif count*112+256 > config['max_output_tokens']:
        reason, status = 'joint_output_capacity_exceeded', 'incomplete'
    elif tokens+config['max_output_tokens'] > config['context_window']:
        reason, status = 'evidence_request_exceeds_context', 'incomplete'
    elif tokens+config['max_output_tokens'] > config['total_budget']:
        reason, status = 'evidence_request_exceeds_budget', 'incomplete'
    if row.get('reason') != reason or row.get('status') != status:
        raise ValueError('Preflight reason/status does not match deterministic capacity checks')


def preflight(out, config, records, labels, tokenizer):
    """Every selected exact-tokenizer dry run must finish before sealing a freeze."""
    validate_config(config)
    count = selected_dataset(config)['count']
    if len(records) != count or len({row['id'] for row in records}) != count:
        raise ValueError(f'Preflight requires all{count} unique records')
    if tokenizer.fingerprint != config['tokenizer_sha256']:
        raise ValueError('Preflight tokenizer differs from the configured tokenizer')
    started = now()
    frozen_code = code_hashes()
    frozen_inputs = input_hashes(out, config)
    compiler = None
    if config.get('fresh_inputs_only'):
        from scripts.analysis.validate_evidence_controls import make_grammar_compiler, validate_control_grammars
        compiler, metadata = make_grammar_compiler(tokenizer)
        backend = dict(status='pending', compiler=metadata, records={}, controls={}, model_calls=0)
        save(out/'backend-preflight.json', backend)
    for index, record in enumerate(records):
        save(out/'preparation-progress.json', dict(state='preflight', total=count, finished=index,
             current=record['id'], updated_at=now()))
        row = call_evidence(record, labels, tokenizer, config, dry_run=True)
        validate_rows([record], [row], labels, config)
        packet_hash = validate_model_boundary(row, labels)
        row['candidate_count'] = len(row['evidence_packet']['candidates'])
        try:
            validate_preflight_row(row, config)
        except ValueError as error:
            raise RuntimeError('Evidence-only preflight failed: '+record['id']+' / '+str(row.get('reason'))) from error
        if compiler is not None:
            try:
                backend['records'][record['id']] = validate_control_grammars(row, labels, compiler)
            except Exception as error:
                backend.update(status='failed', failed_phase='records', failed_id=record['id'], error=str(error))
                save(out/'backend-preflight.json', backend)
                raise
            save(out/'backend-preflight.json', backend)
        proof = {key: copy.deepcopy(row.get(key)) for key in (
            'id', 'mode', 'status', 'reason', 'calls', 'planned_calls', 'candidate_count', 'usage', 'ledger', 'input_tokens',
            'model', 'temperature', 'source_material_sha256', 'labels_sha256', 'label_policy_sha256',
            'tokenizer_sha256', 'output_limit', 'budget', 'request_plan', 'request_plan_sha256', 'max_supplement_rounds', 'output_transport','protocol_version','supplement_policy',
            'full_report','candidate_discovery','thinking_token_budget','input_encoding','assessment_policy')}
        proof.update(packet_sha256=packet_hash, messages_sha256=digest(row.get('messages')))
        if 'request_plan' not in row:
            proof.pop('request_plan', None)
            proof.pop('request_plan_sha256', None)
        save(out/'preflight'/f'{index:06}.json', proof)
    if code_hashes() != frozen_code or input_hashes(out, config) != frozen_inputs:
        raise ValueError('Code or inputs changed during preflight')
    save(out/'preflight/completed.json', dict(total=count, completed=count, model_calls=0,
        started_at=started, completed_at=now(), protocol=protocol(config), code_hashes=frozen_code,
        input_hashes=frozen_inputs))
    save(out/'preparation-progress.json', dict(state='preflight_completed', total=count,
                                             finished=count, updated_at=now()))
    return compiler


def load_preflight(out, config, records, labels):
    count = selected_dataset(config)['count']
    proof = read(out/'preflight/completed.json')
    paths = sorted((out/'preflight').glob('[0-9]*.json'))
    if (len(paths) != count or proof.get('completed') != count or proof.get('total') != count
            or proof.get('model_calls') != 0):
        raise ValueError(f'Preflight must be complete for all{count} records')
    if (proof.get('protocol') != protocol(config) or proof.get('code_hashes') != code_hashes()
            or proof.get('input_hashes') != input_hashes(out, config)):
        raise ValueError('Preflight code, inputs or protocol changed')
    rows = [read(path) for path in paths]
    validate_rows(records, rows, labels, config)
    if {row['id'] for row in rows} != {record['id'] for record in records}:
        raise ValueError(f'Preflight lacks the complete{count} ID set')
    for row in rows:
        validate_preflight_row(row, config)
        if not row.get('packet_sha256') or not row.get('messages_sha256'):
            raise ValueError('Preflight contains an unsuccessful or nonzero-call row')
    return {row['id']: row for row in rows}


def pin_comparator(out, name, source, arm, records, labels, config):
    """Copy completed comparator rows and pin originals, never use them as new rows."""
    dataset = selected_dataset(config)
    source = Path(source).resolve()
    prior = read(source/'config.json')
    if prior.get('phase') != arm:
        raise ValueError('Comparator phase differs from requested arm')
    for key in IDENTITY_FIELDS:
        if prior.get(key) != config.get(key):
            raise ValueError('Comparator configuration mismatch: '+key)
    for relative, expected in read(source/'freeze.json')['files'].items():
        if sha256(source/relative) != expected:
            raise ValueError('Comparator frozen artifact changed: '+relative)
    original_inputs = source/'inputs'/dataset['name']
    if read(original_inputs/'records.json') != records or read(original_inputs/'labels.json') != labels:
        raise ValueError('Comparator input identity differs, including truth or static evidence')
    paths = sorted((source/'runs'/dataset['name']/arm).glob('[0-9]*.json'))
    rows = [read(path) for path in paths]
    if len(rows) != dataset['count'] or any(row.get('execution_state') != 'terminal' for row in rows):
        raise ValueError(f"Comparator must contain all{dataset['count']} terminal rows")
    validate_rows(records, rows, labels, config)
    if {row['id'] for row in rows} != {record['id'] for record in records}:
        raise ValueError('Comparator IDs differ from the selected inputs')
    if arm == 'direct':
        if any(row.get('mode') != 'direct' for row in rows):
            raise ValueError('Direct comparator contains a different method')
        completion = read(source/'direct-completed.json')
        if completion.get('samples') != sum(item['count'] for item in prior['datasets']):
            raise ValueError('Direct baseline completion marker differs from its frozen scope')
        for row in rows:
            require_validated_inference(row, config['model'])
    target = out/'comparators'/name
    target.mkdir(parents=True, exist_ok=False)
    originals = [source/'freeze.json', source/'config.json', original_inputs/'records.json',
                 original_inputs/'labels.json', *paths]
    if arm == 'direct':
        originals.append(source/'direct-completed.json')
    for filename in ('freeze.json', 'config.json'):
        shutil.copy2(source/filename, target/filename)
    row_hashes = {}
    for index, path in enumerate(paths):
        dest = target/'rows'/f'{index:06}.json'
        dest.parent.mkdir(exist_ok=True)
        shutil.copy2(path, dest)
        row_hashes[dest.name] = sha256(dest)
    save(target/'manifest.json', dict(name=name, source=str(source), arm=arm, samples=dataset['count'],
        original_files={str(path): sha256(path) for path in originals}, rows=row_hashes,
        freeze_sha256=sha256(source/'freeze.json'), config_sha256=sha256(source/'config.json'),
        records_sha256=digest(records), labels_sha256=digest(labels), copied_at=now()))


def read_comparators(out, config, records, labels):
    if config.get('fresh_inputs_only'):
        if (out/'comparators').exists():
            raise ValueError('Fresh-input experiments must not contain reused model outputs')
        return {}
    count = selected_dataset(config)['count']
    outputs = {}
    for target in sorted((out/'comparators').iterdir()):
        if not target.is_dir():
            continue
        manifest = read(target/'manifest.json')
        if manifest.get('records_sha256') != digest(records) or manifest.get('labels_sha256') != digest(labels):
            raise ValueError('Comparator input identity changed')
        for filename, expected in manifest['original_files'].items():
            if sha256(filename) != expected:
                raise ValueError('Original comparator hash changed: '+filename)
        if (sha256(target/'freeze.json') != manifest['freeze_sha256']
                or sha256(target/'config.json') != manifest['config_sha256']):
            raise ValueError('Comparator manifest/configuration changed')
        paths = sorted((target/'rows').glob('[0-9]*.json'))
        if len(paths) != count or manifest.get('samples') != count or {path.name: sha256(path) for path in paths} != manifest['rows']:
            raise ValueError('Comparator row hashes changed or rows are missing')
        rows = [read(path) for path in paths]
        validate_rows(records, rows, labels, config)
        outputs[target.name] = rows
    if 'direct' not in outputs:
        raise ValueError('The completed direct comparator is required')
    return outputs


def build_comparison(records, labels, config, comparators, outputs, state='completed'):
    dataset = selected_dataset(config)
    if config.get('full_report'):
        from contract_evidence.evaluations.report_evaluation import evaluate_reports, project_supported_report
        target_labels=config.get('evaluation_labels',labels)
        validate_rows(records,outputs,labels,config)
        extra=[f'SWC-{i:03d}' for i in range(1,999) if f'SWC-{i:03d}' not in target_labels]
        if 'short_address' not in target_labels:extra.append('short_address')
        report=evaluate_reports(records,[project_supported_report(r) for r in outputs],target_labels,
            additional_labels=extra,family_policy=config.get('family_policy'))
        report.update(ledger_cost=ledger_cost(outputs),result_files=len(outputs),
                      inference_coverage=inference_coverage(outputs,config['model']))
        elsa_evaluation = config.get('evaluation_policy') == ELSA_EVALUATION_POLICY
        if elsa_evaluation:
            contract = report['family_metrics']['contract_metrics']
            report.update(primary_metric='elsa_contract_f1', elsa_contract_f1=contract['f1'],
                          elsa_contract_metrics=copy.deepcopy(contract))
        result = dict(schema='evidence-full-report-comparison-v1',state=state,dataset=dataset['name'],
                    protocol=protocol(config),evidence_only=report,
                    primary_metric='elsa_contract_f1' if elsa_evaluation else
                                   'family_metrics' if config.get('family_policy') else 'contract_metrics',
                    interpretation='All supported findings; fixed original sample denominator and complete call costs.')
        if elsa_evaluation:
            result['evaluation_policy'] = ELSA_EVALUATION_POLICY
        return result
    elsa_evaluation = config.get('evaluation_policy') == ELSA_EVALUATION_POLICY
    metric = 'elsa_contract_f1' if elsa_evaluation else 'set_hit_rate' if dataset['label_sets'] else 'accuracy'
    reports = {}
    for name, rows in dict(comparators, evidence_only=outputs).items():
        validate_rows(records, rows, labels, config)
        if config.get('output_policy') == 'principal_family_v1':
            from contract_evidence.evaluations.principal_evaluation import evaluate_principal_reports
            report = evaluate_principal_reports(records, rows, config['evaluation_labels'],
                                                family_policy=config['family_policy'])
            if elsa_evaluation:
                contract = report['full_report_supplement']['family_metrics']['contract_metrics']
                report.update(primary_metric=metric, principal_diagnostic_metric='accuracy',
                              elsa_contract_f1=contract['f1'], elsa_contract_metrics=copy.deepcopy(contract))
        else:
            report = (evaluate_label_sets if dataset['label_sets'] else evaluate)(records, rows, labels)
        statuses = Counter(row['status'] for row in rows)
        if len(rows) < len(records):
            statuses['missing'] = len(records)-len(rows)
        coverage = inference_coverage(rows, config['model'])
        coverage.update(total_samples=len(records), missing_result_samples=len(records)-len(rows),
                        validated_fraction=coverage['validated_response_samples']/len(records))
        macro_labels = report.get('macro_labels', [label for label in labels if label != 'no_target'])
        target_f1 = [report['per_class'][label]['f1'] for label in macro_labels]
        report.update(result_files=len(rows), statuses=dict(statuses), inference_coverage=coverage,
            ledger_cost=ledger_cost(rows), target_macro_f1=sum(target_f1)/len(target_f1) if target_f1 else 0,
            elapsed_seconds=sum(row.get('elapsed_seconds', 0) for row in rows),
            terminal_samples=sum(row.get('execution_state') == 'terminal' for row in rows),
            isolated_failures=[dict(id=row['id'], **row['sample_failure']) for row in rows if row.get('sample_failure')],
            no_candidate_evidence_samples=sum(row.get('reason') == 'no_candidate_evidence' for row in rows),
            zero_call_reasons=dict(Counter(row['reason'] for row in rows
                if row.get('status') == 'incomplete' and row.get('reason') in ZERO_CALL_REASONS
                and zero_call_accounting(row))))
        reports[name] = report
    result = dict(state=state, updated_at=now(), samples=len(records), dataset=dataset['name'], protocol=protocol(config),
                  primary_metric=metric, **reports)
    if elsa_evaluation:
        result['evaluation_policy'] = ELSA_EVALUATION_POLICY
        result['diagnostic_metrics'] = ['accuracy', 'per_class', 'confusion_matrix', 'paired_comparisons']
    for name, rows in comparators.items():
        paired = pair_outcomes(records, rows, outputs, dataset['label_sets'])
        paired['evidence_only'] = paired.pop('full_only')
        if name != 'direct':
            paired['comparator_only'] = paired.pop('direct_only')
        result['paired_'+name] = paired
    evidence_score, direct_score = reports['evidence_only'][metric], reports.get('direct', {}).get(metric)
    result.update(evidence_minus_direct=evidence_score-direct_score if evidence_score is not None and direct_score is not None else None,
        interpretation='Development rerun after error inspection, not independent held-out proof. '
            'Same local source/static inputs and fixed model settings; model-visible materials differ. '
            'Direct-source and old source-plus-evidence outputs are frozen comparators only. '
            f"All{dataset['count']} samples remain in the denominator, including missing, failed and zero-call outputs.",
        cost_scope='New formal evidence-only calls are separate from synthetic controls. Static collection, '
            'model loading and preflight are excluded from per-row elapsed time. Known ledger costs are '
            'observed usage only; missing output costs and uncertain calls are never estimated.')
    return result


def write_report(out, config, records, labels, comparators, state):
    dataset = selected_dataset(config)
    paths = sorted((out/'runs'/dataset['name']/'evidence_only').glob('[0-9]*.json'))
    report = build_comparison(records, labels, config, comparators, [read(path) for path in paths], state)
    controls = read(out/'controls/report.json') if (out/'controls/report.json').exists() else None
    report['synthetic_controls'] = controls
    report['control_semantic_policy'] = config.get('control_semantic_policy', 'require_match')
    save(out/'comparison.json', report)
    if config.get('full_report') or config.get('evaluation_policy') == ELSA_EVALUATION_POLICY:
        item=report['evidence_only']; supported=item.get('full_report_supplement',item)
        metrics=supported.get('family_metrics',supported)
        counts=metrics['contract_metrics']['counts'];cost=item['ledger_cost']
        lines = [
            f"{dataset['name']} full-report evaluation: {state}",
            f"Fixed denominator: {len(records)}; result files: {len(paths)}.",
            report['interpretation'],
            'ELSA contract F1 (primary): '+str(metrics['contract_metrics']['f1']),
            'Primary counts: '+json.dumps(counts,sort_keys=True),
            'Contract metrics: '+json.dumps(metrics['contract_metrics'],sort_keys=True),
            'Standard metrics: '+json.dumps(metrics['standard_metrics'],sort_keys=True),
            'All call costs: '+json.dumps(cost,sort_keys=True),
            'Paper alignment: distinct family/category sets; matched_reproduction=false.',
            'See comparison.json for taxonomy policy, per-class metrics and control outcomes.',
            'Shared model service retained; no automatic restart or cleanup.']
        if 'accuracy' in item:
            lines.insert(4, 'Principal-family accuracy (diagnostic): '+str(item['accuracy'])+
                         '; selection calls remain included in all call costs.')
        if controls:
            lines.append('Synthetic controls (separate costs): '+json.dumps(controls,sort_keys=True))
        (out/'report.txt').write_text('\n'.join(lines)+'\n')
        return report
    metric_title = 'Set hit rate' if dataset['label_sets'] else 'Accuracy'
    lines = [f"{dataset['name']} evidence-only development comparison: {state}",
             f'Fixed denominator: {len(records)} samples.', report['interpretation'], '',
             f'Method | {metric_title} | Target macro F1 | Failures | Validated inference | Known tokens | Unknown calls']
    if controls:
        mismatches = [row['id'] for row in controls['cases'] if not row['expected_match']]
        lines[3:3] = ['Synthetic control semantic mismatches: '+(', '.join(mismatches) or 'none')+
            '. Policy: '+report['control_semantic_policy']+'. These are known method limitations; '
            'source boundary, response protocol and usage checks remain enforced.',
            'Synthetic control costs (separate from formal costs): '+json.dumps(controls['ledger_cost'])]
    for name in (*comparators, 'evidence_only'):
        item = report[name]
        score = item[report['primary_metric']]
        score_text = f'{score:.4f}' if score is not None else 'unscored'
        lines.append(f"{name} | {score_text} | {item['target_macro_f1']:.4f} | "
            f"{item['failures']} | {item['inference_coverage']['validated_response_samples']}/{len(records)} | "
            f"{item['ledger_cost']['known_tokens']} | {item['ledger_cost']['unknown_usage_calls']}")
    if 'paired_direct' in report:
        lines.extend(['', 'Paired outcomes: '+json.dumps(report['paired_direct'], sort_keys=True)])
    lines.extend(['', 'Class | Direct F1 | Evidence-only F1 | Support'])
    for label in report['evidence_only']['per_class']:
        direct_f1 = f"{report['direct']['per_class'][label]['f1']:.4f}" if 'direct' in report else 'not run'
        lines.append(f"{label} | {direct_f1} | "
            f"{report['evidence_only']['per_class'][label]['f1']:.4f} | "
            f"{report['evidence_only']['per_class'][label]['support']}")
    lines.extend(['', report['cost_scope'], 'Shared model service retained; no automatic cleanup.'])
    temporary = out/'report.txt.tmp'
    with temporary.open('w') as stream:
        stream.write('\n'.join(lines)+'\n')
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(out/'report.txt')
    return report


def run_controls(out, config, tokenizer, publish):
    records, labels = read(out/'controls/records.json'), read(out/'controls/labels.json')
    expected = {row['id']: row for row in read(out/'controls/expected.json')['cases']}
    if len(records) != 6 or len({row['id'] for row in records}) != 6 or set(expected) != {r['id'] for r in records}:
        raise ValueError('Exactly six independent synthetic controls are required')
    outcomes, rows = [], []
    for index, record in enumerate(records):
        publish(state='controls', current=dict(id=record['id'], index=index))
        row = execute_evidence(out/'controls/evidence_only'/f'{index:06}.json', record,
                               labels, tokenizer, config)
        rows.append(row)
        require_validated_evidence(row, config['model'],
                                   failure_policy=config.get('sample_failure_policy', 'fail_fast'))
        if row.get('sample_failure'):
            save(out/'controls/evidence_only'/f'{index:06}.json', row)
        validate_rows([record], [row], labels, config)
        if row.get('sample_failure', {}).get('stage') != 'preparation':
            validate_model_boundary(row, labels)
        target = expected[record['id']]
        label = (row.get('prediction') or {}).get('label')
        if config.get('full_report'):
            from contract_evidence.evaluations.report_evaluation import project_supported_report
            findings={f['category'] for f in project_supported_report(row)['findings']}
            label=next(iter(findings)) if len(findings)==1 else ('no_target' if row['checks'] and
                all(c['verdict']=='refuted' for c in row['checks']) else None)
        outcomes.append(dict(id=record['id'], status=row['status'], label=label,
            expected_status=target['status'], expected_label=target['label'],
            expected_match=row['status'] == target['status'] and label == target['label']))
        save(out/'controls/report.json', dict(cases=outcomes, ledger_cost=ledger_cost(rows),
             inference_coverage=inference_coverage(rows, config['model']),
             purpose='Independent source-free protocol controls; expectations never enter model messages.'))
    failed = [item['id'] for item in outcomes if not item['expected_match']]
    invalid = [row['id'] for row in rows if not (
        (row['status'] == 'ok' or row['status'] == 'incomplete' and row.get('reason') in (
            'unresolved_evidence', 'supplement_unavailable', 'supplement_no_new_facts', 'supplement_round_limit'))
        and row.get('checks') and row.get('ledger') and row['ledger'][-1].get('status') == 'ok')]
    if invalid and config.get('sample_failure_policy') != 'record_and_continue':
        raise RuntimeError('control_protocol_failure: '+', '.join(invalid)+
                           '; malformed responses cannot be waived by semantic control policy')
    policy = config.get('control_semantic_policy', 'require_match')
    semantic_failed = [identifier for identifier in failed if identifier not in invalid]
    if semantic_failed and policy != 'record_and_continue':
        raise RuntimeError('control_failure: expected semantic outcomes failed for '+', '.join(semantic_failed)+
                           '; formal inference is blocked; inspect controls/report.json')
    save(out/'controls/completed.json', dict(samples=6, completed_at=now(),
        all_semantic_matches=not failed, semantic_mismatch_ids=failed, semantic_policy=policy,
        protocol_failure_ids=invalid, all_protocol_valid=not invalid))


def worker(out, config):
    from contract_evidence.runtime.budget import LocalTokenizer
    verify_frozen(out, config)
    records, labels = load_inputs(out, config)
    dataset = selected_dataset(config)
    comparators = read_comparators(out, config, records, labels)
    proofs = load_preflight(out, config, records, labels)
    tokenizer = LocalTokenizer(config['model_path'])
    if tokenizer.fingerprint != config['tokenizer_sha256']:
        raise ValueError('Tokenizer changed after freeze')
    progress = dict(state='starting', total=dataset['count'], finished=0,
                    preflight_finished=dataset['count'], started_at=now())

    def publish(**values):
        progress.update(values, updated_at=now())
        save(out/'worker-progress.json', progress)

    publish()
    try:
        if config.get('smoke', True):
            run_controls(out, config, tokenizer, publish)
        publish(state='running', formal_started_at=now())
        for index, record in enumerate(records):
            publish(current=dict(dataset=dataset['name'], index=index, id=record['id'], arm='evidence_only'))
            row = execute_evidence(out/'runs'/dataset['name']/'evidence_only'/f'{index:06}.json', record,
                                   labels, tokenizer, config, proofs[record['id']])
            require_validated_evidence(row, config['model'], proof=proofs[record['id']],
                                       failure_policy=config.get('sample_failure_policy', 'fail_fast'))
            if row.get('sample_failure'):
                save(out/'runs'/dataset['name']/'evidence_only'/f'{index:06}.json', row)
            validate_rows([record], [row], labels, config)
            if (row.get('sample_failure', {}).get('stage') != 'preparation'
                    and validate_model_boundary(row, labels) != proofs[record['id']]['packet_sha256']):
                raise ValueError('Evidence packet differs from frozen preflight: '+record['id'])
            publish(finished=index+1, last_status=row['status'], last_reason=row.get('reason'),
                    failed_samples=progress.get('failed_samples', 0)+int(row['status']=='failed'),
                    incomplete_samples=progress.get('incomplete_samples', 0)+int(row['status']=='incomplete'))
            write_report(out, config, records, labels, comparators, 'running')
        write_report(out, config, records, labels, comparators, 'completed')
        publish(state='completed', current=None, finished_at=now())
    except BaseException as error:
        publish(state='failed', error=type(error).__name__+': '+str(error), finished_at=now())
        write_report(out, config, records, labels, comparators, 'failed')
        raise


def verify_frozen(out, config):
    validate_config(config)
    dataset = selected_dataset(config)
    manifest = read(out/'freeze.json')
    mandatory = {'config.json', 'preflight/completed.json',
        'inputs/'+dataset['name']+'/records.json', 'inputs/'+dataset['name']+'/labels.json',
        str(script_path('run_smartbugs_evidence.py', out/'code_snapshot').relative_to(out))}
    mandatory.add('static-source-provenance.json' if config.get('fresh_inputs_only') else 'comparators/direct/manifest.json')
    if config.get('fresh_inputs_only'):
        mandatory.add('backend-preflight.json')
    if not mandatory <= set(manifest.get('files', {})):
        raise ValueError('Frozen manifest lacks required experiment artifacts')
    for relative, expected in manifest['files'].items():
        if sha256(out/relative) != expected:
            raise ValueError('Frozen artifact changed: '+relative)
    for filename, expected in manifest.get('external_files', {}).items():
        if sha256(filename) != expected:
            raise ValueError('Frozen model artifact changed: '+filename)
    if read(out/'config.json') != config:
        raise ValueError('Runtime configuration differs from frozen configuration')
    if config.get('fresh_inputs_only'):
        backend = read(out/'backend-preflight.json')
        if (backend.get('status') != 'passed' or backend.get('model_calls') != 0
                or backend.get('compiler', {}).get('tokenizer_sha256') != config['tokenizer_sha256']
                or len(backend.get('records', {})) != dataset['count']
                or len(backend.get('controls', {})) != 6):
            raise ValueError('Fresh experiment lacks complete vocabulary grammar preflight')
    if not read(out/'service_metadata/weights-verification.json').get('all_verified'):
        raise ValueError('Frozen model weight verification failed')
    if Path(config['code_root']).resolve() != CODE.resolve():
        raise ValueError('Must execute the frozen code snapshot')


def load_prepared_controls(path, originals):
    """Check pinned CPU preparation before it becomes frozen model input."""
    from scripts.analysis.prepare_evidence_controls import verify_prepared_controls
    path = Path(path).resolve()
    provenance = read(path/'provenance.json')
    files = provenance.get('files', {})
    if not isinstance(files, dict) or not {'records.json', 'original-records.json'} <= set(files):
        raise ValueError('Prepared control material is not pinned')
    for relative, expected in files.items():
        part = Path(relative)
        if part.is_absolute() or '..' in part.parts or not (path/part).is_relative_to(path):
            raise ValueError('Prepared control artifact escapes preparation directory')
        if sha256(path/part) != expected:
            raise ValueError('Prepared control artifact changed: '+relative)
    if read(path/'original-records.json') != originals:
        raise ValueError('Prepared controls came from different original controls')
    prepared = read(path/'records.json')
    verification = verify_prepared_controls(originals, prepared)
    if any(provenance.get(key) != value for key, value in verification.items()):
        raise ValueError('Prepared control provenance differs from verified artifacts')
    return prepared


def freeze(out, baseline=DEFAULT_BASELINE, old_full=None, *, dataset=DATASET, include_old_full=True,
           record_control_mismatches=False,reasoning_method=None,fresh_inputs=False,
           model_profile=DEFAULT_MODEL_PROFILE, service_pid=None, service_metadata=None, prepared_controls=None,
           principal_output=False, continue_on_sample_error=False, shared_context=False, evaluation_policy=None):
    from contract_evidence.runtime.budget import LocalTokenizer
    if dataset not in DATASETS:
        raise ValueError('Unknown registered dataset: '+str(dataset))
    out, baseline = Path(out).resolve(), Path(baseline).resolve()
    old_full = Path(old_full).resolve() if old_full else baseline/'full_phase'
    if out.exists():
        raise FileExistsError(out)
    prepared_records = (load_prepared_controls(prepared_controls, read(old_full/'controls/records.json'))
                        if prepared_controls is not None else None)
    prior = read(old_full/'config.json')
    config = {key: copy.deepcopy(prior[key]) for key in (*IDENTITY_FIELDS, 'python', 'service', 'timeout') if key != 'temperature'}
    service_artifacts = None
    if model_profile is not None:
        if model_profile not in MODEL_PROFILES:
            raise ValueError('Unknown registered model profile: '+str(model_profile))
        config.update({key: value for key, value in FIXED.items() if key != 'model'})
        config.update(MODEL_PROFILES[model_profile], model_profile=model_profile)
        service_artifacts = capture_profile_service(config, service_pid, service_metadata)
        config['tokenizer_sha256'] = LocalTokenizer(config['model_path']).fingerprint
        if not fresh_inputs:
            for source in ([baseline, old_full] if include_old_full else [baseline]):
                comparator = read(source/'config.json')
                for key in IDENTITY_FIELDS:
                    if comparator.get(key) != config.get(key):
                        raise ValueError('Comparator configuration mismatch: '+key+'; use --fresh-inputs for a new model')
    elif service_pid is not None or service_metadata is not None:
        raise ValueError('Service overrides require a registered model profile')
    config.update(mode='evidence_only', temperature=FIXED['temperature'], datasets=[copy.deepcopy(DATASETS[dataset])],execution_steps=True,
        code_root=str(out/'code_snapshot'), created_at=now(), smoke=True, old_predictions_reused=False,
        control_semantic_policy='record_and_continue' if record_control_mismatches else 'require_match',
        baseline_path=str(baseline), old_source_plus_evidence_path=str(old_full),
        include_old_full_comparator=include_old_full and not fresh_inputs)
    if fresh_inputs:
        config.update(fresh_inputs_only=True, project_root=str(CODE), model_predictions_reused=False,
                      full_report=True,reasoning_method=reasoning_method or 'grounded_evidence_v2')
        if dataset==DATASET:
            from contract_evidence.common.taxonomy import SMARTBUGS_LEGACY_UNION_FAMILY_POLICY
            config.update(family_policy=SMARTBUGS_LEGACY_UNION_FAMILY_POLICY,candidate_discovery='source_patterns_v1',
                          output_policy='supported_families_v1',
                          evaluation_labels=read(baseline/f'inputs/{dataset}/labels.json'))
    if reasoning_method is not None:
        if reasoning_method not in ('staged_evidence_v1','grounded_evidence_v2'):raise ValueError('Unknown reasoning method')
        config['reasoning_method']=reasoning_method
    if principal_output:
        if not fresh_inputs or dataset != DATASET:
            raise ValueError('Principal-family output requires fresh SmartBugs inputs')
        config.update(output_policy='principal_family_v1', full_report=False)
    if evaluation_policy is not None:
        config['evaluation_policy'] = evaluation_policy
    if continue_on_sample_error:
        config['sample_failure_policy'] = 'record_and_continue'
    if shared_context:
        config['input_encoding'] = 'shared_structures_v1'
    if prepared_controls is not None:
        config['control_evidence_preparation'] = 'compiler_native_v1'
    validate_config(config)
    out.mkdir(parents=True, exist_ok=False)
    target_inputs = out/'inputs'/dataset
    target_inputs.mkdir(parents=True)
    if fresh_inputs:
        source_manifest = read(baseline/'freeze.json')
        material_paths = ('config.json', f'inputs/{dataset}/records.json', f'inputs/{dataset}/labels.json')
        for name in material_paths:
            if source_manifest.get('files', {}).get(name) != sha256(baseline/name):
                raise ValueError('Frozen input material changed or is not pinned: '+name)
        save(out/'static-source-provenance.json', dict(source=str(baseline),
            source_freeze_sha256=sha256(baseline/'freeze.json'),
            source_files={name: source_manifest['files'][name] for name in material_paths},
            source_temperature=validate_temperature(read(baseline/'config.json').get('temperature', 0)),
            predictions_copied=False, model_calls=0))
    for name in ('records.json', 'labels.json'):
        shutil.copy2(baseline/'inputs'/dataset/name, target_inputs/name)
    for name in ('records.json', 'labels.json', 'expected.json'):
        target = out/'controls'/name
        target.parent.mkdir(exist_ok=True)
        shutil.copy2(old_full/'controls'/name, target)
    if prepared_records is not None:
        shutil.copytree(prepared_controls, out/'controls/preparation')
        copied = load_prepared_controls(out/'controls/preparation', read(out/'controls/records.json'))
        if copied != prepared_records:
            raise ValueError('Prepared controls changed while copying')
        save(out/'controls/records.json', copied)
    for name in ('server-config.json', 'server-launch.json', 'server-identity.json', 'weights-verification.json'):
        target = out/'service_metadata'/name
        target.parent.mkdir(exist_ok=True)
        if service_artifacts is None:
            shutil.copy2(old_full/name, target)
        else:
            save(target, service_artifacts[name.removesuffix('.json').replace('-', '_')])
    server, launch, identity = (read(out/'service_metadata'/name) for name in
        ('server-config.json', 'server-launch.json', 'server-identity.json'))
    if (launch['argv'] != server['argv'] or launch['pid'] != identity['identity']['pid']
            or config['service']['pid'] != launch['pid']
            or config['service']['start_ticks'] != identity['identity']['start_ticks']
            or config['service']['argv'] != launch['argv']
            or not read(out/'service_metadata/weights-verification.json').get('all_verified')):
        raise ValueError('Frozen service configuration, identity or weights differ')
    records, labels = load_inputs(out, config)
    if not fresh_inputs:
        pin_comparator(out, 'direct', baseline, 'direct', records, labels, config)
        if include_old_full:
            pin_comparator(out, 'old_source_plus_evidence', old_full, 'full', records, labels, config)
    for folder in ('contract_evidence', 'scripts', 'tests'):
        for path in (CODE/folder).rglob('*.py'):
            target = out/'code_snapshot'/path.relative_to(CODE)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
    for name in ('pyproject.toml', 'README.md'):
        shutil.copy2(CODE/name, out/'code_snapshot'/name)
    shutil.copytree(CODE/'tests/fixtures', out/'code_snapshot/tests/fixtures')
    shutil.copytree(CODE/'examples', out/'code_snapshot/examples', ignore=shutil.ignore_patterns('__pycache__'))
    fixture = Path('experiment_results/joint-7b-143-v6-20261030-084806/supervise.py')
    (out/'code_snapshot'/fixture).parent.mkdir(parents=True)
    shutil.copy2(CODE/fixture, out/'code_snapshot'/fixture)
    save(out/'config.json', config)
    tokenizer = LocalTokenizer(config['model_path'])
    compiler = preflight(out, config, records, labels, tokenizer)
    if fresh_inputs:
        from scripts.analysis.validate_evidence_controls import validate_control_grammars
        backend = read(out/'backend-preflight.json')
    # Controls also traverse the new builder and exact tokenizer before any call.
    control_labels = read(out/'controls/labels.json')
    controls = read(out/'controls/records.json')
    if len(controls) != 6 or len({row['id'] for row in controls}) != 6:
        raise ValueError('Exactly six independent synthetic controls are required')
    for index, record in enumerate(controls):
        row = call_evidence(record, control_labels, tokenizer, config, dry_run=True)
        validate_rows([record], [row], control_labels, config)
        validate_model_boundary(row, control_labels)
        if row.get('status') != 'prepared' or row.get('calls') != 0 or row.get('ledger') != []:
            raise ValueError('Synthetic control preflight failed: '+record['id'])
        if fresh_inputs:
            try:
                backend['controls'][record['id']] = validate_control_grammars(row, control_labels, compiler)
            except Exception as error:
                backend.update(status='failed', failed_phase='controls', failed_id=record['id'], error=str(error))
                save(out/'backend-preflight.json', backend)
                raise
            save(out/'backend-preflight.json', backend)
        save(out/'controls/preflight'/f'{index:06}.json', row)
    if fresh_inputs:
        backend['status'] = 'passed'
        save(out/'backend-preflight.json', backend)
    # The preflight ran against live code; prove the copied executable is identical.
    for relative, expected in read(out/'preflight/completed.json')['code_hashes'].items():
        if sha256(out/'code_snapshot'/relative) != expected:
            raise ValueError('Code snapshot differs from the successful preflight')
    paths = [path for folder in ('code_snapshot', 'inputs', 'controls', 'comparators', 'service_metadata', 'preflight')
             for path in (out/folder).rglob('*') if path.is_file()]
    paths.append(out/'config.json')
    if fresh_inputs:
        paths.append(out/'static-source-provenance.json')
        paths.append(out/'backend-preflight.json')
    external = [path for path in Path(config['model_path']).iterdir() if path.suffix in {'.json', '.txt', '.jinja'}]
    save(out/'freeze.json', dict(frozen_at=now(), samples=DATASETS[dataset]['count'], new_formal_arm='evidence_only',
        files={str(path.relative_to(out)): sha256(path) for path in paths},
        external_files={str(path): sha256(path) for path in external}))
    if fresh_inputs:
        save(out/'progress.json', dict(state='prepared', total=len(records), finished=0,
            model_calls=0, prepared_at=now(), automatic_restart=False))
    return config


def supervise(out, config):
    verify_frozen(out, config)
    count = selected_dataset(config)['count']
    with (out/'supervisor.started').open('x') as stream:
        stream.write(now()+'\n')
        stream.flush()
        os.fsync(stream.fileno())
    child = child_identity = None
    members = []
    lifecycle = dict(state='starting', started_at=now(), supervisor_pid=os.getpid(),
                     model_retained_for_inspection=True)

    def stop(signum, frame):
        raise KeyboardInterrupt('Supervisor signal '+str(signum))

    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, stop)
    try:
        service = owners.adopt(config['service'])
        lifecycle['service'] = service
        env = dict(os.environ, PYTHONPATH=str(CODE), PYTHONDONTWRITEBYTECODE='1',
                   HF_HUB_OFFLINE='1', TRANSFORMERS_OFFLINE='1', TOKENIZERS_PARALLELISM='false')
        with (out/'worker.log').open('ab', buffering=0) as log:
            child = subprocess.Popen([config['python'], '-B', '-u', str(Path(__file__).resolve()),
                '--config', str(out/'config.json'), '--worker'], cwd=CODE, env=env,
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        child_identity = owners.identity(child.pid)
        while child.poll() is None:
            if not owners.same_process(service) and config.get('sample_failure_policy') != 'record_and_continue':
                raise RuntimeError('Adopted model service exited; automatic continuation forbidden')
            members = owners.capture_owned(child_identity, members)
            progress = read(out/'worker-progress.json') if (out/'worker-progress.json').exists() else {}
            lifecycle.update(state=progress.get('state', 'starting'), updated_at=now(), worker_pid=child.pid)
            save(out/'lifecycle.json', lifecycle)
            save(out/'progress.json', dict(progress, supervisor_pid=os.getpid(), heartbeat_at=now(),
                                           service_pid=service['pid'], worker_pid=child.pid))
            time.sleep(10)
        if child.returncode != 0:
            raise RuntimeError('Worker exited '+str(child.returncode)+'; no automatic retry; inspect worker.log')
        progress = read(out/'worker-progress.json')
        if progress.get('state') != 'completed' or progress.get('finished') != count or progress.get('total') != count:
            raise RuntimeError(f'Worker exited without all{count} terminal rows')
        lifecycle.update(state='completed', completed_at=now())
        save(out/'progress.json', dict(progress, heartbeat_at=now(), supervisor_pid=os.getpid()))
    except BaseException as error:
        lifecycle.update(state='interrupted' if isinstance(error, KeyboardInterrupt) else 'failed',
            error=type(error).__name__+': '+str(error), traceback=traceback.format_exc())
        if child_identity is not None and child is not None and child.poll() is None:
            lifecycle['worker_cleanup'] = owners.stop_owned(child_identity, members)
        progress = read(out/'worker-progress.json') if (out/'worker-progress.json').exists() else {}
        save(out/'progress.json', dict(progress, state=lifecycle['state'], error=lifecycle['error'],
            heartbeat_at=now(), supervisor_pid=os.getpid(), model_retained_for_inspection=True))
        try:
            records, labels = load_inputs(out, config)
            comparators = read_comparators(out, config, records, labels)
            write_report(out, config, records, labels, comparators, lifecycle['state'])
        except Exception as reporting_error:
            lifecycle['reporting_error'] = type(reporting_error).__name__+': '+str(reporting_error)
        raise
    finally:
        lifecycle['updated_at'] = now()
        save(out/'lifecycle.json', lifecycle)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--freeze', action='store_true', help='CPU-only preparation; never starts inference')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--baseline', type=Path, default=DEFAULT_BASELINE)
    parser.add_argument('--old-full', type=Path)
    parser.add_argument('--model-profile', choices=MODEL_PROFILES,
                        help='Registered model for a new freeze (default: '+DEFAULT_MODEL_PROFILE+')')
    parser.add_argument('--service-pid', type=int, help='Existing model server PID; never starts a service')
    parser.add_argument('--service-metadata', type=Path, help='Directory containing matching weights-verification.json')
    parser.add_argument('--prepared-controls', type=Path, help='Verified CPU compiler/native preparation of unchanged controls')
    parser.add_argument('--principal-output', action='store_true',
                        help='SmartBugs final single-family classification with full-report diagnostics')
    parser.add_argument('--evaluation-policy', choices=[ELSA_EVALUATION_POLICY],
                        help='Score all supported families; fresh full reports avoid principal-selection calls')
    parser.add_argument('--shared-context', action='store_true',
                        help='Freeze lossless shared structures for large grounded evidence inputs')
    parser.add_argument('--continue-on-sample-error', action='store_true',
                        help='Record terminal sample failures and unknown usage; continue without retrying uncertain calls')
    parser.add_argument('--dataset', choices=DATASETS, default=DATASET)
    parser.add_argument('--without-old-full-comparator', action='store_true')
    parser.add_argument('--fresh-inputs', action='store_true',
        help='Reuse only frozen input material; prepare temperature-1 outputs without completed comparators')
    parser.add_argument('--reasoning-method',choices=['staged_evidence_v1','grounded_evidence_v2'],help='Opt-in source-free candidate review when freezing')
    parser.add_argument('--config', type=Path)
    parser.add_argument('--worker', action='store_true')
    parser.add_argument('--record-control-mismatches', action='store_true',
        help='Freeze an explicit policy to report semantic control errors and continue formal inference; '
             'response protocol and accounting failures still stop execution')
    args = parser.parse_args()
    if args.freeze:
        if args.output is None or args.config is not None or args.worker:
            parser.error('--freeze requires --output and excludes --config/--worker')
        config = freeze(args.output, args.baseline, args.old_full,
                        dataset=args.dataset, include_old_full=not args.without_old_full_comparator,
                        record_control_mismatches=args.record_control_mismatches,reasoning_method=args.reasoning_method,
                        fresh_inputs=args.fresh_inputs, model_profile=args.model_profile or DEFAULT_MODEL_PROFILE,
                        service_pid=args.service_pid, service_metadata=args.service_metadata,
                        prepared_controls=args.prepared_controls, principal_output=args.principal_output,
                        continue_on_sample_error=args.continue_on_sample_error, shared_context=args.shared_context,
                        evaluation_policy=args.evaluation_policy)
        print(json.dumps(dict(output=str(args.output.resolve()), samples=selected_dataset(config)['count'], model_calls=0,
                              code_root=config['code_root'])))
    else:
        if (args.config is None or args.output is not None or args.record_control_mismatches
                or args.dataset != DATASET or args.without_old_full_comparator or args.reasoning_method or args.fresh_inputs
                or args.model_profile or args.service_pid is not None or args.service_metadata is not None
                or args.prepared_controls is not None or args.principal_output or args.continue_on_sample_error or args.shared_context
                or args.evaluation_policy is not None):
            parser.error('Execution requires --config and excludes --output')
        out = args.config.resolve().parent
        (worker if args.worker else supervise)(out, read(args.config))


if __name__ == '__main__':
    main()
