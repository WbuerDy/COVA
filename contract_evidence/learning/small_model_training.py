"""CPU-only preprocessing and provenance for local candidate SFT and inference.

No torch/transformers imports: tokenizer objects are supplied by the CLI boundary.
Hashes of structured data use sorted compact UTF-8 JSON, strings use exact UTF-8.
"""
import hashlib
import json
import os
import re
from pathlib import Path

from contract_evidence.common.hashing import stream_digest
from contract_evidence.common.schema import DEFAULT_LABELS, strict_json
from contract_evidence.learning.small_model_schema import candidate_messages, strip_comments

PREDICTION_SCHEMA = 'elsa-small-candidate-predictions-v1'
OUTPUT_POLICIES = ('strict_json_v1', 'single_json_fence_v1')


def sha256(value):
    data = value if isinstance(value, str) else json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(data.encode('utf-8')).hexdigest()


def file_sha256(path):
    return stream_digest(path, chunk_size=8 * 1024 * 1024)


def directory_hashes(path):
    path = Path(path)
    return {str(p.relative_to(path)): file_sha256(p) for p in sorted(path.rglob('*')) if p.is_file() and not p.name.startswith('.')}


def atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + f'.{os.getpid()}.tmp')
    temp.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + '\n', encoding='utf-8')
    os.replace(temp, path)


def chat_ids(tokenizer, messages, generation=False):
    ids = tokenizer.apply_chat_template(messages, tokenize=True, add_generation_prompt=generation, return_dict=False)
    if hasattr(ids, 'keys'):
        ids = ids['input_ids']
    if hasattr(ids, 'tolist'):
        ids = ids.tolist()
    if ids and isinstance(ids[0], list):
        if len(ids) != 1:
            raise ValueError('Expected a single chat sequence')
        ids = ids[0]
    if not isinstance(ids, list) or any(type(x) is not int for x in ids):
        raise ValueError('Tokenizer did not return token IDs')
    return ids


def parse_candidates(raw, window, max_candidates=16, *, output_policy='strict_json_v1'):
    if output_policy not in OUTPUT_POLICIES:
        raise ValueError('Unknown candidate output policy')
    result = dict(json_valid=False, candidates=[], rejected_candidates=[], error=None)
    try:
        text = raw
        if output_policy == 'single_json_fence_v1' and isinstance(raw, str):
            match = re.fullmatch(r'\s*```(?:json)?[ \t]*\r?\n(.*?)\r?\n```\s*', raw, re.DOTALL)
            if match and '```' not in match[1]:
                text = match[1]
        value = strict_json(text)
        if not isinstance(value, dict) or set(value) != {'candidates'} or not isinstance(value['candidates'], list):
            raise ValueError('Expected exactly a candidates array')
        result['json_valid'] = True
        for index, c in enumerate(value['candidates']):
            reason = None
            if index >= max_candidates:
                reason = 'candidate cap exceeded'
            elif not isinstance(c, dict) or set(c) != {'category', 'file', 'start_line', 'end_line', 'question'}:
                reason = 'candidate fields invalid'
            elif not isinstance(c['category'], str) or c['category'] not in DEFAULT_LABELS:
                reason = 'unknown category'
            elif c['file'] != window['alias']:
                reason = 'file does not match prompt alias'
            elif (type(c['start_line']) is not int or type(c['end_line']) is not int or
                  not window['start_line'] <= c['start_line'] <= c['end_line'] <= window['end_line']):
                reason = 'span outside visible source'
            elif not isinstance(c['question'], str) or not c['question'].strip() or len(c['question']) > 1000:
                reason = 'invalid question'
            if reason:
                result['rejected_candidates'].append(dict(candidate=c, error=reason))
            else:
                result['candidates'].append(dict(c, file=window['filename']))
    except (ValueError, TypeError) as exc:
        result['error'] = str(exc)
    return result


def encode_training_row(row, tokenizer, max_length):
    messages = row.get('messages')
    expected = candidate_messages(row['source'], row['filename'], row['start_line'])
    if not isinstance(messages, list) or len(messages) != 3 or messages[:-1] != expected or messages[-1].get('role') != 'assistant':
        raise ValueError('training prompt mismatch or metadata leakage')
    answer = strict_json(messages[-1]['content'])
    if answer != {'candidates': row['targets']}:
        raise ValueError('assistant target mismatch')
    window = dict(alias=row['filename'], filename=row['filename'], start_line=row['start_line'], end_line=row['start_line'] + len(row['source'].splitlines()) - 1)
    parsed = parse_candidates(messages[-1]['content'], window, max_candidates=1000)
    if not parsed['json_valid'] or parsed['rejected_candidates']:
        raise ValueError('invalid or ungrounded assistant target')
    prompt = chat_ids(tokenizer, messages[:-1], True)
    complete = chat_ids(tokenizer, messages)
    if complete[:len(prompt)] != prompt or len(complete) <= len(prompt):
        raise ValueError('chat template assistant prefix mismatch')
    if tokenizer.eos_token_id not in complete[len(prompt):]:
        raise ValueError('assistant end-of-turn token missing')
    if len(complete) > max_length:
        raise ValueError(f'overlength sequence: {len(complete)} > {max_length}')
    return dict(input_ids=complete, attention_mask=[1]*len(complete), labels=[-100]*len(prompt) + complete[len(prompt):])


def pad_features(features, pad_token_id):
    longest = max(len(f['input_ids']) for f in features)
    return {key: [f[key] + [pad]*(longest-len(f[key])) for f in features]
            for key, pad in [('input_ids', pad_token_id), ('attention_mask', 0), ('labels', -100)]}


def load_training_corpus(directory):
    directory = Path(directory)
    manifest_path = directory/'manifest.json'
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    if not manifest.get('training_ready') or manifest.get('tokenizer', {}).get('kind') != 'actual':
        raise ValueError('Corpus is not training_ready with actual tokenizer')
    result = dict(manifest=manifest, manifest_sha256=file_sha256(manifest_path))
    # Deliberately never open test.jsonl during training or validation.
    for split in ('train', 'validation'):
        path = directory/(split+'.jsonl')
        if file_sha256(path) != manifest['outputs'][split]['sha256']:
            raise ValueError(f'{split} output hash mismatch')
        rows = [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines() if line.strip()]
        if not rows:
            raise ValueError(f'{split} has no rows')
        if split in manifest.get('counts', {}) and len(rows) != manifest['counts'][split]:
            raise ValueError(f'{split} count mismatch')
        result[split] = rows
    return result


def validate_tokenizer(tokenizer, model_path, manifest):
    identity = manifest['tokenizer']
    if sha256(tokenizer.chat_template) != identity['chat_template_sha256']:
        raise ValueError('chat template hash mismatch')
    for name, expected in identity['files'].items():
        if file_sha256(Path(model_path)/name) != expected:
            raise ValueError(f'tokenizer file hash mismatch: {name}')


def prediction_windows(record, mode='full_record', window_lines=80, window_overlap=20, max_windows=32):
    from contract_evidence.baselines.direct_baseline import source_material_sha256, _sources
    if mode not in ('full_record', 'dataset_windows'):
        raise ValueError('Unknown prediction mode')
    if type(window_lines) is not int or not 0 <= window_overlap < window_lines or max_windows < 1:
        raise ValueError('Invalid window limits')
    if not isinstance(record.get('id'), str) or not record['id']:
        raise ValueError('record id must be nonempty text')
    _sources(record)  # enforce source/dependency shape before any hash or alias assignment
    primary = record.get('filename', 'contract.sol')
    sources = [(primary, record['source'])] + sorted(record.get('dependencies', {}).items())
    if mode == 'dataset_windows' and record.get('dependencies'):
        raise ValueError('dataset window cannot have dependencies')
    aliases = {('contract.sol' if i == 0 else f'dependency_{i}.sol'): name for i, (name, _) in enumerate(sources)}
    if mode == 'dataset_windows':
        aliases = {primary: primary}
    bound = dict(record_id=record['id'], source_material_sha256=source_material_sha256(record),
                 files={name:sha256(source) for name, source in sorted(sources)}, aliases=aliases)
    windows=[]
    available=0
    for alias, (filename, source) in zip(aliases, sources):
        lines=source.splitlines()
        clean_lines=strip_comments(source).splitlines()
        offset=record.get('start_line',1) if mode == 'dataset_windows' else 1
        if type(offset) is not int or offset < 1:
            raise ValueError('Invalid original source offset')
        starts=[0] if mode == 'dataset_windows' else range(0,len(lines),window_lines-window_overlap)
        for start in starts:
            if start and start + window_overlap >= len(lines):
                break
            raw='\n'.join(lines[start:start+window_lines]) if mode == 'full_record' else source
            visible='\n'.join(clean_lines[start:start+window_lines]) if mode == 'full_record' else strip_comments(source)
            available += 1
            if len(windows) < max_windows:
                windows.append(dict(filename=filename,alias=alias,start_line=offset+start,
                    end_line=offset+start+len(raw.splitlines())-1,source=raw,
                    source_sha256=sha256(raw),visible_source_sha256=sha256(visible),
                    messages=candidate_messages(visible,alias,offset+start)))
    bound['windows_available']=available
    bound['windows_omitted']=available-len(windows)
    return bound, windows


def evaluate_predictions(records, gold_rows):
    gold={r['id']:r['targets'] for r in gold_rows}
    matched=predicted=targets=valid_json=calls=anchored_calls=0
    for record in records:
        remaining=list(gold[record['record_id']])
        targets+=len(remaining)
        for call in record['calls']:
            calls+=1
            valid_json+=bool(call.get('json_valid'))
            anchored_calls+=bool(call.get('candidates'))
            for c in call.get('candidates',[]):
                predicted+=1
                for index,t in enumerate(remaining):
                    if c['category']==t['category'] and c['file']==t['file'] and max(c['start_line'],t['start_line']) <= min(c['end_line'],t['end_line']):
                        matched+=1
                        remaining.pop(index)
                        break
    return dict(rows=len(records),calls=calls,valid_json_calls=valid_json,valid_json_call_rate=valid_json/calls if calls else None,
                anchored_candidate_calls=anchored_calls,anchored_candidate_call_rate=anchored_calls/calls if calls else None,
                candidates=predicted,annotated_targets=targets,matched_targets=matched,
                category_overlap_recall=matched/targets if targets else None,
                annotated_candidate_precision=matched/predicted if predicted else None,
                caveat='Positive-only incomplete annotations: precision measures annotated overlap, not factual correctness; empty output never establishes safety.')


def aggregate_usage(usages):
    """Sum actual phase/call ledgers, propagating any unknown field rather than hiding it."""
    usages=list(usages)
    return {key:None if any(usage.get(key) is None for usage in usages)
            else sum(usage[key] for usage in usages)
            for key in ('calls_attempted','prompt_tokens','completion_tokens','total_tokens','elapsed_seconds','unknown_usage_calls')}


def prediction_usage(records):
    return aggregate_usage(dict(calls_attempted=1,prompt_tokens=call['prompt_tokens'],
        completion_tokens=call['completion_tokens'],total_tokens=call['total_tokens'],
        elapsed_seconds=call.get('elapsed_seconds'),unknown_usage_calls=int(not call['usage_known']))
        for record in records for call in record['calls'])


def run_predictions(records, tokenizer, generate, model_identity, *, mode='full_record', window_lines=80,
                    window_overlap=20, max_windows=32, max_candidates=16, max_new_tokens=512,
                    max_input_tokens=3584, on_progress=None, output_policy='strict_json_v1'):
    """Execute a local generator callback; retain every attempted call, even failures.

    Callback receives exact prompt IDs and returns raw_output and output_token_ids
    (including generated EOS). It must enforce the declared deterministic cap.
    source_sha256 on a call hashes its exact raw *window*, files hashes full files.
    """
    import time
    if output_policy not in OUTPUT_POLICIES:
        raise ValueError('Unknown candidate output policy')
    artifact=dict(schema=PREDICTION_SCHEMA,mode=mode,model=model_identity,
        settings=dict(window_lines=window_lines,window_overlap=window_overlap,max_windows=max_windows,
            max_candidates=max_candidates,max_new_tokens=max_new_tokens,max_input_tokens=max_input_tokens,do_sample=False),
        records=[],usage=dict(calls_attempted=0,prompt_tokens=0,completion_tokens=0,total_tokens=0,
                             elapsed_seconds=0.0,unknown_usage_calls=0))
    if output_policy != 'strict_json_v1':
        artifact['settings']['output_policy'] = output_policy
    for record in records:
        bound,windows=prediction_windows(record,mode,window_lines,window_overlap,max_windows)
        bound.update(calls=[],skipped_windows=[])
        artifact['records'].append(bound)
        for window in windows:
            messages=window['messages']
            ids=chat_ids(tokenizer,messages,True)
            rendered=tokenizer.apply_chat_template(messages,tokenize=False,add_generation_prompt=True)
            binding={k:v for k,v in window.items() if k not in ('source','messages')}
            binding.update(messages=messages,messages_sha256=sha256(messages),prompt_sha256=sha256(rendered),
                           input_ids_sha256=sha256(ids),planned_prompt_tokens=len(ids))
            if len(ids)>max_input_tokens:
                bound['skipped_windows'].append(dict(binding,status='skipped',error='prompt exceeds input cap'))
                continue
            call=dict(binding,call_id=f'{record["id"]}:{len(bound["calls"])}',status='pending',error='Generation outcome unknown: pending or interrupted',
                      elapsed_seconds=None,prompt_tokens=len(ids),completion_tokens=None,total_tokens=None,raw_output=None,
                      output_token_ids=None,output_ids_sha256=None,usage_known=False,json_valid=False,
                      candidates=[],rejected_candidates=[])
            bound['calls'].append(call)
            artifact['usage']=prediction_usage(artifact['records'])
            # Persist reservation BEFORE the call: process abort cannot erase an attempt.
            if on_progress:
                on_progress(artifact)
            started=time.perf_counter()
            try:
                generated=generate(ids)
                output=generated['output_token_ids']
                if not isinstance(output,list) or any(type(x) is not int for x in output) or len(output)>max_new_tokens:
                    raise ValueError('Generator returned invalid output IDs or exceeded cap')
                call.update(output_token_ids=output,output_ids_sha256=sha256(output),raw_output=generated['raw_output'],
                            completion_tokens=len(output),total_tokens=len(ids)+len(output),usage_known=True,status='completed')
                call.update(parse_candidates(call['raw_output'],window,max_candidates,output_policy=output_policy))
            except Exception as exc:
                call.update(status='failed',error=f'{type(exc).__name__}: {exc}')
            call['elapsed_seconds']=time.perf_counter()-started
            artifact['usage']=prediction_usage(artifact['records'])
            if on_progress:
                on_progress(artifact)
    return artifact
