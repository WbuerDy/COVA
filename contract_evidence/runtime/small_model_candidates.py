"""Explicit offline small-candidate/large-verifier collaboration boundary.

Artifact hashes prove consistency, not who executed a model. Only locally
reconstructed source excerpts become evidence; generated prose stays in audit.
"""
import copy
import math
import time

from contract_evidence.common.schema import DEFAULT_LABELS, source_digest
from contract_evidence.learning.small_model_training import (PREDICTION_SCHEMA, sha256, prediction_windows,
    chat_ids, parse_candidates, prediction_usage, aggregate_usage, OUTPUT_POLICIES)

PROTOCOL = 'elsa-small-large-evidence-v1'
ZERO = dict(calls=0, usage=dict(input_tokens=0, output_tokens=0))


def _number(value, name, integer=False, nullable=False):
    if value is None and nullable:
        return
    if (type(value) not in ((int,) if integer else (int, float)) or
            value < 0 or not math.isfinite(value)):
        raise ValueError('Invalid actual ' + name)


def _hashes(values, name):
    if not isinstance(values, dict) or not values:
        raise ValueError('Missing immutable ' + name)
    for key, value in values.items():
        if (not isinstance(key, str) or not key or not isinstance(value, str) or
                len(value) != 64 or any(c not in '0123456789abcdef' for c in value)):
            raise ValueError('Invalid immutable ' + name)


def validate_prediction_artifact(record, artifact, tokenizer, expected_model=None):
    """Validate a single ordinary-record artifact against the exact tokenizer.

    Local file hash checks belong to the CLI, which supplies expected_model.
    Python callers are responsible for trusting the supplied tokenizer/model
    identity. No generator, torch import or remote model call happens here.
    """
    if artifact.get('schema') != PREDICTION_SCHEMA or artifact.get('mode') != 'full_record':
        raise ValueError('Expected full_record prediction schema')
    if not isinstance(artifact.get('records'), list) or len(artifact['records']) != 1:
        raise ValueError('Only single-record prediction artifacts are supported')
    model=artifact.get('model', {})
    if expected_model is not None and model != expected_model:
        raise ValueError('Prediction model differs from locally verified identity')
    revision=model.get('revision')
    if (not isinstance(revision,str) or len(revision)!=40 or
            any(c not in '0123456789abcdef' for c in revision) or not model.get('base_model')):
        raise ValueError('Missing immutable model revision')
    for name in ('base_files','tokenizer_files'):
        _hashes(model.get(name),name)
    # Base-only artifacts are valid comparison inputs; adapter hashes may be empty.
    if model.get('adapter_files') != {}:
        _hashes(model.get('adapter_files'),'adapter_files')
    if model.get('chat_template_sha256') != sha256(tokenizer.chat_template):
        raise ValueError('Small tokenizer chat template differs')
    settings=artifact.get('settings',{})
    output_policy=settings.get('output_policy','strict_json_v1')
    if output_policy not in OUTPUT_POLICIES:
        raise ValueError('Unknown candidate output policy')
    for key in ('window_lines','max_windows','max_candidates','max_new_tokens','max_input_tokens'):
        if type(settings.get(key)) is not int or not 1 <= settings[key] <= 1000000:
            raise ValueError('Invalid prediction setting '+key)
    if (type(settings.get('window_overlap')) is not int or not 0 <= settings['window_overlap'] < settings['window_lines'] or
            settings.get('do_sample') is not False):
        raise ValueError('Invalid deterministic prediction settings')
    bound, windows=prediction_windows(record,'full_record',settings['window_lines'],settings['window_overlap'],settings['max_windows'])
    stored=artifact['records'][0]
    for key,value in bound.items():
        if stored.get(key) != value:
            raise ValueError('Prediction record/source binding differs: '+key)
    calls=stored.get('calls');skipped=stored.get('skipped_windows')
    if not isinstance(calls,list) or not isinstance(skipped,list):
        raise ValueError('Missing prediction call ledger')
    # Pending process-abort snapshots may contain only a prefix of windows.
    entries={}
    recorded_windows=len(calls)+len(skipped)
    for entry in calls+skipped:
        key=(entry.get('alias'),entry.get('start_line'),entry.get('end_line'))
        if key in entries:
            raise ValueError('Repeated or replayed prediction window')
        entries[key]=entry
    if len(entries)>len(windows):
        raise ValueError('Unexpected prediction windows')
    seen=[]
    for window in windows:
        key=(window['alias'],window['start_line'],window['end_line'])
        if key not in entries:
            if artifact.get('run_state') == 'completed':
                raise ValueError('Completed prediction omitted a planned window')
            continue
        entry=entries.pop(key)
        ids=chat_ids(tokenizer,window['messages'],True)
        rendered=tokenizer.apply_chat_template(window['messages'],tokenize=False,add_generation_prompt=True)
        expected={k:v for k,v in window.items() if k not in ('source','messages')}
        expected.update(messages=window['messages'],messages_sha256=sha256(window['messages']),prompt_sha256=sha256(rendered),
                        input_ids_sha256=sha256(ids),planned_prompt_tokens=len(ids))
        if any(entry.get(k)!=v for k,v in expected.items()):
            raise ValueError('Prediction prompt/window/tokenizer binding differs')
        if entry.get('status')=='skipped':
            if entry not in skipped or len(ids)<=settings['max_input_tokens']:
                raise ValueError('Invalid skipped prediction window')
            continue
        if entry not in calls or len(ids)>settings['max_input_tokens']:
            raise ValueError('Invalid attempted prediction window')
        seen.append(entry)
        if entry.get('call_id') != f'{record["id"]}:{len(seen)-1}' or entry.get('prompt_tokens') != len(ids):
            raise ValueError('Prediction call identity or actual input count differs')
        for name in ('prompt_tokens','completion_tokens','total_tokens'):
            _number(entry.get(name),name,integer=True,nullable=name!='prompt_tokens')
        _number(entry.get('elapsed_seconds'),'elapsed_seconds',nullable=entry.get('status')=='pending')
        if type(entry.get('usage_known')) is not bool:
            raise ValueError('Missing usage-known flag')
        if entry.get('status')=='completed':
            output=entry.get('output_token_ids')
            if (not isinstance(output,list) or any(type(x) is not int or x<0 for x in output) or
                    len(output)>settings['max_new_tokens'] or entry.get('output_ids_sha256')!=sha256(output) or
                    entry.get('completion_tokens')!=len(output) or entry.get('total_tokens')!=len(ids)+len(output) or
                    entry.get('usage_known') is not True or tokenizer.decode(output,skip_special_tokens=True)!=entry.get('raw_output')):
                raise ValueError('Prediction actual output count/content differs')
            parsed=parse_candidates(entry['raw_output'],window,settings['max_candidates'],output_policy=output_policy)
            if any(entry.get(k)!=v for k,v in parsed.items()):
                raise ValueError('Prediction candidate parsing differs')
        elif entry.get('status') in ('failed','pending'):
            if (entry['usage_known'] or any(entry.get(k) is not None for k in
                    ('completion_tokens','total_tokens','output_token_ids','output_ids_sha256','raw_output')) or
                    entry.get('candidates')!=[] or entry.get('rejected_candidates')!=[] or entry.get('json_valid') is not False):
                raise ValueError('Unknown prediction usage/candidates inconsistent')
            if entry['status']=='pending' and entry.get('elapsed_seconds') is not None:
                raise ValueError('Pending call has known elapsed time')
        else:
            raise ValueError('Unknown prediction call status')
    if entries or seen!=calls:
        raise ValueError('Prediction call ordering/window binding differs')
    usage=prediction_usage([stored])
    if recorded_windows != len(windows) and not any(c['status']=='pending' for c in calls):
        raise ValueError('Incomplete planned windows without a pending reservation')
    recorded_usage=artifact.get('usage',{})
    for key in ('calls_attempted','prompt_tokens','completion_tokens','total_tokens','unknown_usage_calls'):
        _number(recorded_usage.get(key),key,integer=True,nullable=key in ('prompt_tokens','completion_tokens','total_tokens'))
    _number(recorded_usage.get('elapsed_seconds'),'elapsed_seconds',nullable=True)
    if artifact.get('usage')!=usage:
        raise ValueError('Prediction aggregate usage differs from actual calls')
    return copy.deepcopy(stored),usage


def merge_small_candidates(record, calls, artifact_hash, max_candidates, labels):
    """Keep every static report, deduplicating only newly proposed small spans."""
    derived=copy.deepcopy(record)
    decisions=[];seen=set();reports=[]
    sources={record.get('filename','contract.sol'):record['source'],**record.get('dependencies',{})}
    for call in calls:
        for candidate in call['candidates']:
            key=tuple(candidate[k] for k in ('category','file','start_line','end_line'))
            status=('category_not_in_verifier_labels' if candidate['category'] not in labels else
                    'duplicate' if key in seen else 'cap_exceeded' if len(reports)>=max_candidates else 'added')
            seen.add(key)
            decision=dict(call_id=call['call_id'],candidate=copy.deepcopy(candidate),status=status)
            decisions.append(decision)
            if status!='added':continue
            source=sources[candidate['file']]
            lines=source.splitlines(keepends=True)
            start=sum(map(len,lines[:candidate['start_line']-1]))
            end=sum(map(len,lines[:candidate['end_line']]))
            # Exclude the trailing line separator but preserve exact internal bytes.
            excerpt=source[start:end].rstrip('\r\n')
            end=start+len(excerpt)
            if not excerpt.strip():
                decision['status']='empty_source_span';continue
            identifier='small-hypothesis-'+sha256([artifact_hash,key])[:24]
            if any(r.get('id')==identifier for r in derived.get('evidence',[])):
                raise ValueError('Small candidate ID collides with static report')
            reports.append(dict(id=identifier,source='small_model_candidates',tool_run_id='small-model:'+artifact_hash,
                category=candidate['category'],file=candidate['file'],snapshot_id=source_digest(source),polarity='neutral',
                detector=PROTOCOL,description='Unverified source-grounded review hypothesis; risk and protection remain unverified.',
                lines=list(range(candidate['start_line'],candidate['end_line']+1)),quotes=[excerpt],
                facts=[dict(start=start,end=end,quote=excerpt)],location_range=dict(start=start,end=end,quote=excerpt)))
    derived.setdefault('evidence',[]).extend(reports)
    if reports:
        run_id='small-model:'+artifact_hash
        if any(r.get('id')==run_id for r in derived.get('tool_runs',[])):
            raise ValueError('Small candidate run ID collides with static run')
        derived.setdefault('tool_runs',[]).append(dict(id=run_id,tool='small_model_candidates',status='ok',supports=None,
            scope=dict(files=sorted({r['file'] for r in reports}))))
    derived['upstream_cost']=copy.deepcopy(ZERO)
    return derived,decisions


def analyze_small_large(record, artifact, *, small_tokenizer, tokenizer, model, api_base,
                        max_small_candidates=16, total_budget=1048576, labels=None,
                        expected_small_model=None, **verifier_settings):
    """Run the frozen verifier as a locally zero-upstream substage.

    total_budget is a combined actual-token budget, including all candidate
    calls, invalid outputs included. Unknown candidate usage blocks verification.
    """
    if 'upstream_cost' in record and record['upstream_cost']!=ZERO:
        raise ValueError('Static input requires absent or known-zero upstream cost')
    if type(max_small_candidates) is not int or not 1<=max_small_candidates<=256:
        raise ValueError('Small candidate cap must be between 1 and 256')
    if type(total_budget) is not int or total_budget<1:
        raise ValueError('Combined budget must be a positive integer')
    labels=dict(DEFAULT_LABELS, no_target='No supported target') if labels is None else labels
    stored,usage=validate_prediction_artifact(record,artifact,small_tokenizer,expected_small_model)
    artifact_hash=sha256(artifact)
    derived,decisions=merge_small_candidates(record,stored['calls'],artifact_hash,max_small_candidates,labels)
    result=dict(protocol=PROTOCOL,id=record['id'],status='blocked',downstream=None,usage=usage,
        combined_budget=total_budget,verifier_input=derived,
        stage_boundary='Candidate-stage model calls and costs are retained here. The source-bound derived verifier input declares only its own local upstream zero; this wrapper is a model collaboration, not a zero-cost evidence-only experiment.',
        trust_boundary='Offline hashes establish artifact consistency and source/model-content binding, not execution authenticity.',
        candidate_stage=dict(artifact_sha256=artifact_hash,model=copy.deepcopy(artifact['model']),settings=copy.deepcopy(artifact['settings']),
            record_binding={k:v for k,v in stored.items() if k not in ('calls','skipped_windows')},calls=stored['calls'],
            skipped_windows=stored['skipped_windows'],usage=usage,decisions=decisions))
    if usage['unknown_usage_calls']:
        result['reason']='candidate_usage_unknown';return result
    if artifact.get('run_state') not in (None,'completed'):
        result['reason']='candidate_artifact_incomplete';return result
    remaining=total_budget-usage['total_tokens']
    if remaining<=0:
        result['reason']='combined_budget_exhausted';return result
    from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence
    callback=verifier_settings.pop('on_progress',None)
    started=time.perf_counter()
    def publish(downstream):
        current=copy.deepcopy(result)
        verifier_usage=_verifier_usage(downstream,time.perf_counter()-started)
        current.update(downstream=copy.deepcopy(downstream),verifier_usage=verifier_usage,
                       usage=aggregate_usage([usage,verifier_usage]),status=downstream['status'],reason=downstream.get('reason'))
        if callback:callback(current)
    if callback:callback(copy.deepcopy(result))
    downstream=analyze_evidence(derived,tokenizer,model,api_base,total_budget=remaining,labels=labels,on_progress=publish,**verifier_settings)
    from contract_evidence.evidence.runtime.evidence_supplement import validate_versions
    validate_versions(downstream,labels,derived,tokenizer=tokenizer)
    from scripts.run_smartbugs_evidence import validate_model_boundary
    validate_model_boundary(downstream,labels,record=derived)
    result['downstream']=downstream
    verifier_usage=_verifier_usage(downstream,time.perf_counter()-started)
    result.update(status=downstream['status'],reason=downstream.get('reason'),verifier_usage=verifier_usage,
                  usage=aggregate_usage([usage,verifier_usage]))
    return result


def _verifier_usage(row, elapsed):
    usage=row['usage']
    return dict(calls_attempted=row['calls'],prompt_tokens=None if usage is None else usage['input_tokens'],
        completion_tokens=None if usage is None else usage['output_tokens'],total_tokens=row['all_calls_total_tokens'],
        elapsed_seconds=elapsed,unknown_usage_calls=sum(e.get('usage') is None for e in row['ledger']))
