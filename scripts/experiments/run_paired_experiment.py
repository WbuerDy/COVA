#!/usr/bin/env python3
"""Fresh, frozen two-arm experiment using one preloaded model service.

No automatic resumption or retry: exclusive per-arm markers survive ambiguous
requests. A separate supervisor provides a heartbeat during CPU preparation and
GPU calls. On failure the model stays loaded for inspection; successful complete
runs release only the adopted service's verified process lifetimes.
"""
import argparse
from collections import Counter
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import traceback

CODE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(CODE))

from scripts import script_sources
from contract_evidence.common.paths import package_sources
from contract_evidence.baselines.direct_baseline import (analyze_direct, source_material_sha256,
                                               PRINCIPAL_LABEL_POLICY)
from contract_evidence.common.schema import digest, validate_temperature
from scripts.runtime import owned_processes as owners


def now():
    return datetime.now(timezone.utc).isoformat()


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + '.tmp')
    with temporary.open('w') as stream:
        json.dump(value, stream, ensure_ascii=False, separators=(',', ':'))
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)
    descriptor = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def read(path):
    return json.loads(Path(path).read_text())


def schedule(config):
    phase=config.get('phase','paired')
    if phase not in ('paired','direct','full'):
        raise ValueError('Unknown study phase')
    global_index = 0
    for dataset in config['datasets']:
        for index in range(dataset['count']):
            for arm in (('direct','full') if global_index % 2 == 0 else ('full','direct')):
                if phase == 'paired' or phase == arm:
                    yield dataset['name'], index, arm
            global_index += 1


def inference_input(record):
    upstream = record.get('upstream_cost')
    if upstream != dict(calls=0, usage=dict(input_tokens=0,output_tokens=0)):
        raise ValueError('Fresh paired inputs must contain no prior model calls or unknown upstream cost')
    keys = ('id','source','snapshot_id','filename','dependencies','compiler_ast','evidence','tool_runs','upstream_cost')
    result = {key:copy.deepcopy(record[key]) for key in keys if key in record}
    result['label_policy'] = PRINCIPAL_LABEL_POLICY
    return result


def ledger_cost(rows):
    entries = [entry for row in rows for entry in row.get('ledger', [])]
    known = sum(sum(entry['usage'].values()) for entry in entries if entry.get('usage') is not None)
    unknown = sum(entry.get('usage') is None for entry in entries)
    return dict(calls=len(entries),known_tokens=known,unknown_usage_calls=unknown,
                total_tokens=None if unknown else known)


def require_validated_inference(row, model):
    from contract_evidence.evaluations.evaluation import inference_coverage
    entries = row.get('ledger', [])
    if not entries or any(inference_coverage([dict(row, ledger=[entry])],model)[
            'validated_response_samples'] != 1 for entry in entries):
        raise RuntimeError('No validated fixed-model response; inspect accounting/protocol before continuing: '+row['id'])


def metadata_delivery(row, model):
    from contract_evidence.evaluations.evaluation import inference_coverage
    available = {page['id'] for page in row.get('full_method_audit',{}).get('metadata_pages',[])}
    delivered = set()
    for entry in row.get('ledger',[]):
        if inference_coverage([dict(row,ledger=[entry])],model)['validated_response_samples'] != 1:
            continue
        for message in entry.get('messages',[]):
            if message.get('role') != 'user':
                continue
            data = json.loads(message['content'])
            delivered.update(data.get('metadata_coverage',{}).get('included_page_ids',[]))
    return dict(available_pages=len(available),pages_in_validated_requests=len(delivered & available),
                pages_without_validated_request=len(available-delivered))


def execute_once(path, identifier, analyze, initial=None, *, allow_unknown_usage=False):
    """Persist pending accounting before any network attempt; never overwrite a run."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    marker = path.with_suffix('.started')
    if path.exists():
        raise FileExistsError(path)
    with marker.open('x') as stream:
        stream.write(now()+'\n')
        stream.flush()
        os.fsync(stream.fileno())
    started, start_time = now(), time.monotonic()
    latest = dict(initial or {}, id=identifier,status='incomplete',prediction=None,
                  calls=0,ledger=[],usage=dict(input_tokens=0,output_tokens=0))

    def publish(row):
        nonlocal latest
        latest = copy.deepcopy(row)
        latest.update(execution_state='running',started_at=started,updated_at=now(),
                      elapsed_seconds=time.monotonic()-start_time)
        save(path, latest)

    publish(latest)
    try:
        publish(analyze(publish))
    except Exception as error:
        latest.update(status='failed',prediction=None,reason=type(error).__name__+': '+str(error),
                      exception_traceback=traceback.format_exc())
    latest.update(execution_state='terminal',finished_at=now(),
                  elapsed_seconds=time.monotonic()-start_time)
    save(path, latest)
    if not allow_unknown_usage and any(entry.get('usage') is None for entry in latest.get('ledger', [])):
        raise RuntimeError('Unknown usage; automatic continuation/retry forbidden: '+str(path))
    return latest


def validate_rows(records, rows, labels, config):
    temperature = validate_temperature(config.get('temperature', 0))
    inputs = {row['id']:row for row in records}
    if len({row['id'] for row in rows}) != len(rows):
        raise ValueError('Duplicate output IDs')
    for row in rows:
        if validate_temperature(row.get('temperature', 0)) != temperature:
            raise ValueError('Pairing mismatch: temperature / '+row['id'])
        if row['id'] not in inputs:
            raise ValueError('Unexpected output ID')
        expected = dict(model=config['model'],source_material_sha256=source_material_sha256(inputs[row['id']]),
                        labels_sha256=digest(labels),label_policy_sha256=digest(PRINCIPAL_LABEL_POLICY),
                        tokenizer_sha256=config['tokenizer_sha256'],output_limit=config['max_output_tokens'])
        for field,value in expected.items():
            if row.get(field) != value:
                raise ValueError('Pairing mismatch: '+field+' / '+row['id'])
        if any(row.get('budget',{}).get(key) != config[name] for key,name in
               (('limit','total_budget'),('context_window','context_window'))):
            raise ValueError('Pairing mismatch: budget / '+row['id'])


def pair_outcomes(records, direct, full, label_sets):
    outputs = [{row['id']:row for row in rows} for rows in (direct,full)]
    counts = dict(samples=len(records),both_correct=0,direct_only=0,full_only=0,both_incorrect=0)
    for record in records:
        truth = set(record['truth_labels']) if label_sets else {record['truth']}
        hits = []
        for arm in outputs:
            row = arm.get(record['id'], {})
            hits.append(row.get('status') == 'ok' and (row.get('prediction') or {}).get('label') in truth)
        key = ('both_correct' if all(hits) else 'direct_only' if hits[0]
               else 'full_only' if hits[1] else 'both_incorrect')
        counts[key] += 1
    return counts


def verify_frozen(out, config):
    manifest = read(out/'freeze.json')
    for relative, expected in manifest['files'].items():
        path = out/relative
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError('Frozen artifact changed: '+relative)
    for filename, expected in manifest.get('external_files', {}).items():
        if hashlib.sha256(Path(filename).read_bytes()).hexdigest() != expected:
            raise ValueError('Frozen model artifact changed: '+filename)
    if not read(out/'weights-verification.json')['all_verified']:
        raise ValueError('Model shards failed verification')
    if Path(config['code_root']).resolve() != CODE.resolve():
        raise ValueError('Must execute frozen code snapshot')


def load_inputs(out, config):
    loaded = {}
    for dataset in config['datasets']:
        path = out/'inputs'/dataset['name']
        records, labels = read(path/'records.json'), read(path/'labels.json')
        if len(records) != dataset['count'] or len({r['id'] for r in records}) != len(records):
            raise ValueError('Dataset count/IDs mismatch: '+dataset['name'])
        loaded[dataset['name']] = records, labels
    return loaded


def preflight_code_hashes():
    paths = [*package_sources(CODE), *script_sources(CODE)]
    return {str(path.relative_to(CODE)):hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}


def preflight_input_hashes(out, config):
    return {dataset['name']:{name:hashlib.sha256((out/'inputs'/dataset['name']/name).read_bytes()).hexdigest()
            for name in ('records.json','labels.json')} for dataset in config['datasets']}


def preflight_protocol(config):
    return dict({key:config[key] for key in ('model','context_window','max_output_tokens','total_budget','max_rounds','max_repairs')},
        full_method=True,source_first=False,taxonomy_review=True,full_source_fallback=True,native_api_base=None)


def load_full_preflight(out, config, inputs=None):
    """Reuse only a complete zero-call proof of the identical frozen protocol.

    This avoids repeating expensive CPU-only evidence reconstruction after a
    diagnostic sweep. It never imports predictions or substitutes approximate
    token estimates for the exact tokenizer's completed dry runs.
    """
    if not config.get('full_preflight_proof'):
        return {}
    proof=out/'full-preflight-proof'
    manifest,summary=read(proof/'manifest.json'),read(proof/'summary.json')
    expected=sum(dataset['count'] for dataset in config['datasets'])
    if (manifest.get('total') != expected or manifest.get('model_calls') != 0
            or summary.get('completed') != expected or summary.get('total') != expected
            or summary.get('model_calls') != 0 or summary.get('statuses') != {'prepared':expected}
            or summary.get('failures') != []):
        raise ValueError('Preflight proof is not complete and successful with zero calls')
    hashes=preflight_code_hashes()
    if manifest.get('source_hashes') != hashes or summary.get('source_hashes_end') != hashes:
        raise ValueError('Preflight proof code differs from this frozen implementation')
    if (manifest.get('protocol') != preflight_protocol(config)
            or manifest.get('tokenizer_sha256') != config['tokenizer_sha256']):
        raise ValueError('Preflight proof protocol/tokenizer differs')
    hashes=preflight_input_hashes(out,config)
    if manifest.get('input_hashes') != hashes or summary.get('input_hashes_end') != hashes:
        raise ValueError('Preflight proof inputs differ')
    if hashlib.sha256((proof/'driver.py').read_bytes()).hexdigest() != manifest.get('driver_sha256'):
        raise ValueError('Preflight driver differs from recorded proof')
    inputs=load_inputs(out,config) if inputs is None else inputs
    records={(name,row['id']):row for name,(rows,_) in inputs.items() for row in rows}
    rows=[json.loads(line) for line in (proof/'rows.jsonl').read_text().splitlines() if line.strip()]
    result={(row['dataset'],row['id']):row for row in rows}
    if len(rows) != expected or len(result) != len(rows) or set(result) != set(records):
        raise ValueError('Preflight proof must contain the complete dataset/ID set exactly once')
    for key,row in result.items():
        if (row.get('status') != 'prepared' or row.get('calls') != 0
                or row.get('source_material_sha256') != source_material_sha256(records[key])):
            raise ValueError('Preflight proof has a failed or mismatched source row: '+str(key))
    return result


def call_arm(record, labels, arm, tokenizer, config, dry_run=False, on_progress=None):
    from contract_evidence.runtime.workflow import analyze
    kwargs = dict(tokenizer=tokenizer,model=config['model'],api_base=config['api_base'],
                  total_budget=config['total_budget'],context_window=config['context_window'],
                  max_output_tokens=config['max_output_tokens'],timeout=config['timeout'],
                  labels=labels,dry_run=dry_run,on_progress=on_progress)
    if arm == 'direct':
        return analyze_direct(inference_input(record), **kwargs)
    if arm != 'full':
        raise ValueError('Unknown arm')
    return analyze(inference_input(record), **kwargs, full_method=True,source_first=False,
                   taxonomy_review=True,full_source_fallback=True,native_api_base=None,
                   max_rounds=config['max_rounds'],max_repairs=config['max_repairs'])


def verify_direct_phase(out,config):
    """Accept only this study's completed, pinned, fully accounted direct arm."""
    direct=Path(config['direct_phase_path'])
    if hashlib.sha256((direct/'freeze.json').read_bytes()).hexdigest() != config['direct_freeze_sha256']:
        raise ValueError('Direct phase frozen manifest changed')
    prior=read(direct/'config.json')
    if prior.get('phase')!='direct':
        raise ValueError('Only an explicitly frozen direct phase can precede this full phase')
    for key in ('model','model_path','api_base','context_window','max_output_tokens','total_budget','tokenizer_sha256','datasets'):
        if prior.get(key)!=config.get(key):
            raise ValueError('Direct/full phase mismatch: '+key)
    if preflight_input_hashes(direct,prior)!=preflight_input_hashes(out,config):
        raise ValueError('Direct/full phase inputs differ')
    for relative,expected in read(direct/'freeze.json')['files'].items():
        if hashlib.sha256((direct/relative).read_bytes()).hexdigest()!=expected:
            raise ValueError('Direct phase artifact changed: '+relative)
    if not (direct/'direct-completed.json').exists():
        if (direct/'lifecycle.json').exists() and read(direct/'lifecycle.json').get('state') in ('failed','interrupted'):
            raise RuntimeError('Direct phase stopped; full phase will not silently omit its failures')
        return False
    count=0
    for dataset in config['datasets']:
        records=read(out/'inputs'/dataset['name']/'records.json')
        labels=read(out/'inputs'/dataset['name']/'labels.json')
        rows=[read(path) for path in sorted((direct/'runs'/dataset['name']/'direct').glob('[0-9]*.json'))]
        if len(rows)!=len(records) or any(row.get('execution_state')!='terminal' for row in rows):
            raise ValueError('Direct completion lacks all terminal rows')
        validate_rows(records,rows,labels,config)
        for row in rows:
            require_validated_inference(row,config['model'])
        count+=len(rows)
    if read(direct/'direct-completed.json').get('samples')!=count:
        raise ValueError('Direct completion count differs')
    return True


def report_dataset(out, config, dataset, records, labels):
    from contract_evidence.evaluations.evaluation import evaluate, evaluate_label_sets, inference_coverage
    reports, outputs = {}, {}
    for arm in ('direct','full'):
        arm_root=Path(config['direct_phase_path']) if arm=='direct' and config.get('direct_phase_path') else out
        rows = [read(path) for path in sorted((arm_root/'runs'/dataset['name']/arm).glob('[0-9]*.json'))]
        validate_rows(records, rows, labels, config)
        evaluator = evaluate_label_sets if dataset['label_sets'] else evaluate
        result = evaluator(records, rows, labels)
        result.update(result_files=len(rows),inference_coverage=inference_coverage(rows,config['model']),
                      statuses=dict(Counter(row['status'] for row in rows)),ledger_cost=ledger_cost(rows),
                      elapsed_seconds=sum(row.get('elapsed_seconds',0) for row in rows),
                      terminal_samples=sum(row.get('execution_state')=='terminal' for row in rows))
        target = [result['per_class'][label]['f1'] for label in labels if label != 'no_target']
        result['target_macro_f1'] = sum(target)/len(target)
        result['target_macro_f1_labels'] = [label for label in labels if label != 'no_target']
        delivery = [metadata_delivery(row,config['model']) for row in rows]
        result['optional_metadata'] = dict(samples_with_pages=sum(bool(row['available_pages']) for row in delivery),
            **{key:sum(row[key] for row in delivery) for key in
               ('available_pages','pages_in_validated_requests','pages_without_validated_request')})
        reports[arm], outputs[arm] = result, rows
    reports['paired'] = pair_outcomes(records,outputs['direct'],outputs['full'],dataset['label_sets'])
    reports['metric'] = 'set_hit_rate' if dataset['label_sets'] else 'accuracy'
    reports['full_minus_direct'] = reports['full'][reports['metric']] - reports['direct'][reports['metric']]
    reports['static_evidence_cost'] = 'Audited static inputs reused, not model outputs; static collection wall time is excluded. Per-sample elapsed time includes fresh context/prompt construction and model calls; preflight and model loading are separate.'
    save(out/'runs'/dataset['name']/'comparison.json', reports)
    return reports


def worker(out, config):
    from contract_evidence.runtime.budget import LocalTokenizer
    verify_frozen(out,config)
    tokenizer = LocalTokenizer(config['model_path'])
    if tokenizer.fingerprint != config['tokenizer_sha256']:
        raise ValueError('Tokenizer changed after freeze')
    inputs = load_inputs(out,config)
    full_proof = load_full_preflight(out,config,inputs)
    phase=config.get('phase','paired')
    arms=('direct','full') if phase=='paired' else (phase,)
    total = len(arms)*sum(dataset['count'] for dataset in config['datasets'])
    progress = dict(state='preflight',total=total,finished=0,preflight_finished=0,started_at=now())

    def publish(**values):
        progress.update(values,updated_at=now())
        save(out/'worker-progress.json',progress)

    publish()
    plans = {dataset['name']:[] for dataset in config['datasets']}
    for name,index,arm in schedule(config):
        record, labels = inputs[name][0][index], inputs[name][1]
        publish(current=dict(dataset=name,index=index,id=record['id'],arm=arm))
        if arm == 'full' and full_proof:
            row = full_proof[(name,record['id'])]
        else:
            row = call_arm(record,labels,arm,tokenizer,config,dry_run=True)
            validate_rows([record],[row],labels,config)
        plan = {key:row.get(key) for key in ('id','status','reason','calls','input_tokens','initial_reservation','source_material_sha256')}
        plan['arm'] = arm
        if arm == 'full' and full_proof:
            plan['proof'] = 'verified_full_preflight'
        plans[name].append(plan)
        save(out/'preflight'/f'{name}.json',plans[name])
        if row['status'] != 'prepared' or row['calls'] != 0:
            raise ValueError('Complete-source preflight failed: '+name+'/'+record['id']+'/'+arm+'/'+str(row.get('reason')))
        publish(preflight_finished=progress['preflight_finished']+1)
    save(out/'preflight-complete.json',dict(completed_at=now(),samples=total))
    # Independent synthetic controls are logged separately and never become benchmark rows.
    if config.get('smoke', True):
        publish(state='smoke')
        smoke = read(out/'controls/records.json')
        labels = read(out/'controls/labels.json')
        for index,record in enumerate(smoke):
            for arm in arms:
                publish(current=dict(dataset='controls',id=record['id'],arm=arm))
                row = execute_once(out/'controls'/arm/f'{index:06}.json',record['id'],
                    lambda callback:call_arm(record,labels,arm,tokenizer,config,on_progress=callback))
                require_validated_inference(row,config['model'])
        save(out/'controls/completed.json',dict(completed_at=now(),samples=len(arms)*len(smoke)))
        expected = {row['id']:row for row in read(out/'controls/expected.json')['cases']}
        outcomes = []
        for arm in arms:
            for path in sorted((out/'controls'/arm).glob('[0-9]*.json')):
                row = read(path)
                target = expected[row['id']]
                label = (row.get('prediction') or {}).get('label')
                outcomes.append(dict(id=row['id'],arm=arm,status=row['status'],label=label,
                    expected_status=target['status'],expected_label=target['label'],
                    expected_match=row['status']==target['status'] and label==target['label']))
        save(out/'controls/report.json',dict(cases=outcomes,purpose='Independent protocol controls; all outcomes reported; no benchmark selection or prompt tuning.'))
    publish(state='running',current=None,formal_started_at=now())
    remaining = {dataset['name']:len(arms)*dataset['count'] for dataset in config['datasets']}
    for name,index,arm in schedule(config):
        record, labels = inputs[name][0][index], inputs[name][1]
        publish(current=dict(dataset=name,index=index,id=record['id'],arm=arm))
        initial = dict(model=config['model'],source_material_sha256=source_material_sha256(record),
            labels_sha256=digest(labels),label_policy_sha256=digest(PRINCIPAL_LABEL_POLICY),
            tokenizer_sha256=tokenizer.fingerprint,output_limit=config['max_output_tokens'],
            budget=dict(limit=config['total_budget'],context_window=config['context_window']))
        row = execute_once(out/'runs'/name/arm/f'{index:06}.json',record['id'],
                     lambda callback:call_arm(record,labels,arm,tokenizer,config,on_progress=callback), initial)
        require_validated_inference(row,config['model'])
        validate_rows([record],[row],labels,config)
        publish(finished=progress['finished']+1)
        remaining[name] -= 1
        if not remaining[name] and phase!='direct':
            dataset = next(value for value in config['datasets'] if value['name'] == name)
            report_dataset(out,config,dataset,*inputs[name])
    if phase=='direct':
        save(out/'direct-completed.json',dict(completed_at=now(),samples=total,
             purpose='Fresh direct arm complete; labels and accuracy remain unevaluated until full method is frozen.'))
        publish(state='completed',current=None,finished_at=now())
        return
    publish(state='evaluating',current=None)
    reports = {dataset['name']:report_dataset(out,config,dataset,*inputs[dataset['name']])
               for dataset in config['datasets']}
    save(out/'comparison.json',dict(completed_at=now(),total=2*sum(d['count'] for d in config['datasets']),datasets=reports,
        interpretation='Combined-method comparison, not separate identification of each innovation. Same full sources and caps; actual token/call counts differ.'))
    publish(state='completed',finished_at=now())


def supervise(out,config):
    verify_frozen(out,config)
    with (out/'supervisor.started').open('x') as stream:
        stream.write(now()+'\n')
    service = owners.adopt(config['service'])
    service_members = owners.capture_owned(service)
    child, child_identity, child_members = None, None, []
    lifecycle = dict(state='starting',started_at=now(),supervisor_pid=os.getpid(),service=service)

    def stop(signum, frame):
        raise KeyboardInterrupt('Supervisor signal '+str(signum))
    for signum in (signal.SIGTERM,signal.SIGINT):
        signal.signal(signum,stop)
    try:
        if config.get('phase')=='full':
            while not verify_direct_phase(out,config):
                if not owners.same_process(service):
                    raise RuntimeError('Adopted model service exited while waiting for direct phase')
                lifecycle.update(state='waiting_for_direct_phase',updated_at=now())
                save(out/'lifecycle.json',lifecycle)
                save(out/'progress.json',dict(state=lifecycle['state'],heartbeat_at=now(),supervisor_pid=os.getpid()))
                time.sleep(10)
        env = dict(os.environ, PYTHONPATH=str(CODE),PYTHONDONTWRITEBYTECODE='1',
                   HF_HUB_OFFLINE='1',TRANSFORMERS_OFFLINE='1',TOKENIZERS_PARALLELISM='false')
        with (out/'worker.log').open('ab', buffering=0) as log:
            child = subprocess.Popen([config['python'],'-B','-u',str(Path(__file__).resolve()),
                 '--config',str(out/'config.json'),'--worker'],cwd=CODE,env=env,stdin=subprocess.DEVNULL,
                 stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
        child_identity=owners.identity(child.pid)
        while child.poll() is None:
            if not owners.same_process(service):
                raise RuntimeError('Adopted model service exited')
            service_members=owners.capture_owned(service,service_members)
            child_members=owners.capture_owned(child_identity,child_members)
            progress=read(out/'worker-progress.json') if (out/'worker-progress.json').exists() else {}
            lifecycle.update(state=progress.get('state','starting'),updated_at=now(),worker_pid=child.pid)
            save(out/'progress.json',dict(progress,supervisor_pid=os.getpid(),heartbeat_at=now(),service_pid=service['pid']))
            save(out/'lifecycle.json',lifecycle)
            time.sleep(10)
        if child.returncode != 0:
            raise RuntimeError('Worker exited '+str(child.returncode)+'; inspect worker.log; no automatic retry')
        progress=read(out/'worker-progress.json')
        if progress.get('state') != 'completed' or progress.get('finished') != progress.get('total'):
            raise RuntimeError('Worker exited without all paired rows terminal')
        lifecycle.update(state='completed',completed_at=now())
        if config.get('phase')=='direct':
            lifecycle['service_retained_for_full_phase']=True
        else:
            lifecycle['service_cleanup']=owners.stop_owned(service,service_members)
        save(out/'progress.json',dict(progress,heartbeat_at=now(),supervisor_pid=os.getpid()))
    except BaseException as error:
        lifecycle.update(state='interrupted' if isinstance(error,KeyboardInterrupt) else 'failed',
                         error=type(error).__name__+': '+str(error),traceback=traceback.format_exc(),
                         model_retained_for_inspection=owners.same_process(service))
        if child_identity is not None:
            lifecycle['worker_cleanup']=owners.stop_owned(child_identity,child_members)
        try:
            progress = read(out/'worker-progress.json') if (out/'worker-progress.json').exists() else {}
            save(out/'progress.json',dict(progress,state=lifecycle['state'],error=lifecycle['error'],heartbeat_at=now(),
                                        supervisor_pid=os.getpid(),model_retained_for_inspection=lifecycle['model_retained_for_inspection']))
            if config.get('phase')!='direct':
                inputs=load_inputs(out,config)
                partial={dataset['name']:report_dataset(out,config,dataset,*inputs[dataset['name']])
                         for dataset in config['datasets']}
                save(out/'partial-comparison.json',dict(state=lifecycle['state'],updated_at=now(),datasets=partial))
        except Exception as reporting_error:
            lifecycle['reporting_error']=str(reporting_error)
        raise
    finally:
        lifecycle['updated_at']=now()
        save(out/'lifecycle.json',lifecycle)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--worker',action='store_true')
    args=parser.parse_args()
    out=args.config.resolve().parent
    config=read(args.config)
    (worker if args.worker else supervise)(out,config)


if __name__=='__main__':
    main()
