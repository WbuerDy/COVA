#!/usr/bin/env python3
"""Frozen three-way comparison: prepare offline, start once, retain every result."""
import argparse
import copy
import csv
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import traceback

CODE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(CODE))

from contract_evidence.common.hashing import file_digest as sha
from contract_evidence.common.paths import script_path
from contract_evidence.baselines.direct_baseline import source_material_sha256
from contract_evidence.common.schema import digest, validate_temperature
from contract_evidence.evaluations.report_evaluation import evaluate_reports, project_supported_report
from contract_evidence.common.taxonomy import expand_native_labels, family_policy_metadata
from scripts.runtime import owned_processes as owners
from scripts.experiments.run_paired_experiment import execute_once, inference_input, ledger_cost, now, read, save

METHODS = ('ours', 'elsa', 'direct')
DATASET = 'SmartBugs-curated'


def verify_files(root, files):
    for name, expected in files.items():
        if sha(Path(root) / name) != expected:
            raise ValueError('Frozen file changed: ' + name)


def validate_terminal_row(row, record, config):
    temperature = validate_temperature(config.get('temperature', 0))
    if validate_temperature(row.get('temperature', 0)) != temperature:
        raise ValueError('Result temperature differs from experiment configuration')
    if (config.get('family_policy') is not None and row.get('mode') in
            ('evidence_only', 'direct_report', 'ours', 'direct')
            and (not config.get('native_labels_sha256')
                 or row.get('labels_sha256') != config['native_labels_sha256'])):
        raise ValueError('Result native-label configuration differs from family experiment scope')
    if (row.get('execution_state') != 'terminal' or row.get('id') != record['id']
            or row.get('model') != config['model']
            or row.get('tokenizer_sha256') != config['tokenizer_sha256']
            or row.get('source_material_sha256') != source_material_sha256(record)
            or row.get('exception_traceback')):
        raise ValueError('Result identity or execution failure requires inspection: ' + record['id'])
    entries = row.get('ledger')
    if not isinstance(entries, list) or type(row.get('calls')) is not int or row['calls'] != len(entries):
        raise ValueError('Invalid ledger count')
    usage = dict(input_tokens=0, output_tokens=0)
    for entry in entries:
        if validate_temperature(entry.get('temperature', 0)) != temperature:
            raise ValueError('Ledger temperature differs from experiment configuration')
        # Old failed records may have no envelope. Newly recorded requests must
        # bind their sampling value to the exact wire hash, including failures.
        if 'temperature' in entry:
            payload = dict(model=row['model'], messages=entry['messages'],
                max_tokens=entry['output_limit'], temperature=entry['temperature'])
            if row.get('mode') == 'evidence_only':
                payload.update(entry['wire_format'])
            elif row.get('mode') == 'direct_report':
                payload['response_format'] = entry['response_format']
            elif entry.get('phase') == 'elsa_structure_summary':
                payload.update(top_p=1.0, frequency_penalty=0.0, presence_penalty=0.0)
            if digest(payload) != entry.get('request_sha256'):
                raise ValueError('Ledger request identity mismatch')
        actual = entry.get('usage')
        if (entry.get('status') == 'pending' or not isinstance(actual, dict)
                or any(type(actual.get(k)) is not int or actual[k] < 0 for k in usage)):
            raise ValueError('Unknown usage or pending request; automatic continuation forbidden')
        count, output = entry.get('input_tokens'), entry.get('output_limit')
        if (type(count) is not int or type(output) is not int or count < 0 or output <= 0
                or actual['input_tokens'] != count or actual['output_tokens'] > output
                or output > config['max_output_tokens'] or count + output > config['context_window']):
            raise ValueError('Request or response violates fixed limits')
        response = entry.get('response')
        if isinstance(response, dict):
            observed = response.get('usage', {})
            if (response.get('model') != config['model']
                    or observed.get('prompt_tokens') != actual['input_tokens']
                    or observed.get('completion_tokens') != actual['output_tokens']):
                raise ValueError('Response model or accounting mismatch')
        for key in usage:
            usage[key] += actual[key]
    if row.get('usage') != usage or sum(usage.values()) > config['total_budget']:
        raise ValueError('Result accounting mismatch or exceeded total budget')
    if row.get('upstream_cost') != dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)):
        raise ValueError('Unexpected upstream model cost')


def extra_labels(labels, *, family_policy=None):
    # Predeclared output domain, not chosen from predictions. 000 means empty;
    # author 999 is explicitly normalized to benchmark_other by its adapter.
    values = [f'SWC-{i:03d}' for i in range(1, 999) if f'SWC-{i:03d}' not in labels]
    if family_policy is not None:
        family_policy_metadata(family_policy)
        values.extend(label for label in ('short_address', 'benchmark_other') if label not in labels)
    return values


def score_three_way(records, projected, labels, *, family_policy=None):
    identifiers = {r['id'] for r in records}
    if len(identifiers) != len(records) or set(projected) != set(METHODS):
        raise ValueError('All three methods and unique records are required')
    reports = {}
    additional = extra_labels(labels, family_policy=family_policy)
    for arm in METHODS:
        rows = projected[arm]
        if len(rows) != len(records) or {r['id'] for r in rows} != identifiers:
            raise ValueError('All terminal sample results are required for ' + arm)
        reports[arm] = evaluate_reports(records, rows, labels, additional_labels=additional,
                                        family_policy=family_policy)
    comparison = dict(schema='three-way-comparison-v1', complete=True, samples=len(records),
        methods=list(METHODS), reports=reports,
        protocol=dict(matching_unit='distinct_category_per_contract', failed_samples_retained=True,
            target_macro_labels=[k for k in labels if k != 'no_target'],
            additional_output_labels=additional, matched_paper_reproduction=False,
            elsa_variant='ELSA-OneShot-WI3-published-weights',
            elsa_weights=dict(mythril=.3, slither=.2, smartcheck=.1),
            limitations=['Development dataset, not held out.',
                'ELSA main-paper three-tool configuration adapted to the common local model and frozen tool outputs.',
                'Paper location matching and alarm deduplication are not fully specified.']))
    if family_policy is not None:
        comparison.update(schema='three-way-family-comparison-v1', primary_metrics='family_metrics')
        comparison['protocol'].update(matching_unit='distinct_family_per_contract',
            taxonomy_policy=family_policy_metadata(family_policy),
            target_macro_labels=reports['ours']['family_metrics']['standard_metrics']['macro_labels'],
            historical_target_labels=[k for k in labels if k != 'no_target'],
            native_subtype_truth_adjudicated=False)
        comparison['protocol']['limitations'].append(
            'Family matches do not establish native-subtype or location matches; historical OTHER remains mixed.')
    return comparison


def evidence_driver(path):
    driver = (script_path('run_smartbugs_evidence.py', path/'code_snapshot')
              if read(path / 'config.json').get('fresh_inputs_only') else path / 'run_validation.py')
    spec = importlib.util.spec_from_file_location('frozen_evidence_driver', driver)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify_experiment(out):
    config = read(out / 'config.json')
    verify_files(out, read(out / 'freeze.json')['files'])
    evidence = Path(config['evidence_experiment'])
    if sha(evidence / 'freeze.json') != config['evidence_freeze_sha256']:
        raise ValueError('Evidence experiment identity changed')
    driver = evidence_driver(evidence)
    if config.get('fresh_inputs_only'):
        driver.verify_frozen(evidence, read(evidence / 'config.json'))
    else:
        driver.verify_manifest(evidence, read(evidence / 'freeze.json'))
    if sha(__file__) != config['driver_sha256']:
        raise ValueError('Run the frozen three-way driver')
    return config


def call_args(config, tokenizer, labels):
    native_labels = expand_native_labels(labels, family_policy=config.get('family_policy'))
    return dict(tokenizer=tokenizer, labels=native_labels, model=config['model'], api_base=config['api_base'],
        total_budget=config['total_budget'], context_window=config['context_window'],
        max_output_tokens=config['max_output_tokens'], timeout=config['timeout'],
        temperature=validate_temperature(config.get('temperature', 0)))


def prepare(out, evidence, audit_path):
    from contract_evidence.runtime.budget import LocalTokenizer
    from contract_evidence.baselines.direct_report import analyze_direct_report
    from contract_evidence.baselines.elsa_baseline import analyze_elsa_report
    from contract_evidence.baselines.elsa_inputs import prepare_elsa_inputs
    from scripts.analysis.validate_evidence_controls import make_grammar_compiler
    evidence = evidence.resolve(); audit_path = audit_path.resolve()
    if out.exists() or read(evidence / 'progress.json')['state'] != 'prepared':
        raise ValueError('Use a new comparison directory and a fully prepared fresh evidence experiment')
    frozen_driver = script_path('run_three_way_experiment.py', evidence/'code_snapshot')
    if Path(__file__).resolve() != frozen_driver.resolve():
        raise ValueError('Invoke prepare with the code already frozen inside the evidence experiment')
    evdriver = evidence_driver(evidence)
    config = read(evidence / 'config.json')
    if config.get('fresh_inputs_only'):
        evdriver.verify_frozen(evidence, config)
    else:
        evdriver.verify_manifest(evidence, read(evidence / 'freeze.json'))
    if validate_temperature(config.get('temperature', 0)) != 1:
        raise ValueError('New three-way experiments require temperature=1 and fresh model outputs')
    records = read(evidence / f'inputs/{DATASET}/records.json')
    labels = read(evidence / f'inputs/{DATASET}/labels.json')
    if config.get('evaluation_labels', labels) != labels:
        raise ValueError('Evaluation labels must match the frozen original benchmark labels')
    if config.get('family_policy') is not None:
        native_labels = expand_native_labels(labels, family_policy=config['family_policy'])
        config.update(taxonomy_policy=family_policy_metadata(config['family_policy']),
            evaluation_labels=copy.deepcopy(labels), evaluation_labels_sha256=digest(labels),
            native_labels_sha256=digest(native_labels))
    audit = read(audit_path)
    if len(records) != 143 or {x['id'] for x in audit['samples']} != {r['id'] for r in records}:
        raise ValueError('Exactly the same 143 audited input IDs are required')
    out.mkdir(parents=True)
    (out / 'inputs').mkdir(); (out / 'reports').mkdir()
    shutil.copytree(audit_path.parent / 'author-509c987', out / 'author')
    shutil.copy2(audit_path.parent / 'source-manifest.json', out / 'author-manifest.json')
    shutil.copy2(audit_path, out / 'author-input-audit.json')
    template = Path(config['project_root']) / '.venv-mythril/lib/python3.10/site-packages/mythril/analysis/templates/report_as_text.jinja2'
    shutil.copy2(template, out / 'mythril-report-as-text.jinja2')
    assets = dict(code_root=str(out / 'author'), manifest=str(out / 'author-manifest.json'),
                  mythril_template=str(out / 'mythril-report-as-text.jinja2'),
                  mythril_template_sha256=sha(out / 'mythril-report-as-text.jinja2'))
    config.update(evidence_experiment=str(evidence), evidence_freeze_sha256=sha(evidence / 'freeze.json'),
        driver=str(frozen_driver), driver_sha256=sha(frozen_driver), created_at=now(),
        method_order=['direct', 'ours', 'elsa'], author_assets=assets, model_predictions_reused=False,
        automatic_restart=False, extra_report_labels=extra_labels(labels, family_policy=config.get('family_policy')))
    save(out / 'config.json', config)
    save(out / 'progress.json', dict(state='preparing', samples=143, total=429, finished=0, model_calls=0))
    tokenizer = LocalTokenizer(config['model_path'])
    if tokenizer.fingerprint != config['tokenizer_sha256']:
        raise ValueError('Tokenizer identity changed')
    compiler, compiler_info = make_grammar_compiler(tokenizer)
    native = {sample['id']: sample for sample in audit['samples']}
    proofs = {}
    for index, record in enumerate(records):
        prepared = prepare_elsa_inputs(inference_input(record), native[record['id']], assets)
        save(out / 'inputs' / f'{index:06}.json', prepared)
        direct = analyze_direct_report(inference_input(record), **call_args(config, tokenizer, labels), dry_run=True)
        compiler.compile_json_schema(json.dumps(direct['response_format']['json_schema']['schema']))
        elsa = analyze_elsa_report(inference_input(record), **call_args(config, tokenizer, labels),
            tool_reports=prepared['tool_reports'], author_assets=assets, dry_run=True)
        proofs[record['id']] = dict(source_material_sha256=source_material_sha256(record),
            direct_request_sha256=direct['request_sha256'], direct_reason=direct['reason'],
            direct_input_tokens=direct['input_tokens'], elsa_status=elsa['status'],
            elsa_dry_run=elsa)
        save(out / 'progress.json', dict(state='preparing', total=429, finished=0,
            preflight_finished=index + 1, current=record['id'], model_calls=0, updated_at=now()))
    save(out / 'preflight.json', dict(model_calls=0, grammar_compiler=compiler_info, samples=proofs))
    frozen = [p for p in out.rglob('*') if p.is_file() and p.name != 'progress.json']
    save(out / 'freeze.json', dict(created_at=now(), files={str(p.relative_to(out)): sha(p) for p in frozen}))
    verify_experiment(out)
    save(out / 'progress.json', dict(state='prepared', total=429, finished=0, model_calls=0, updated_at=now()))
    return dict(state='prepared', samples=143, methods=3, model_calls=0)


def claim_evidence(evidence, owner):
    """Use the evidence launcher's own lock/marker to exclude competing starts."""
    with (evidence / 'launch.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if (read(evidence / 'progress.json')['state'] != 'prepared'
                or (evidence / 'launch.started').exists() or (evidence / 'driver.started').exists()
                or any((evidence / f'runs/{DATASET}/evidence_only').iterdir())):
            raise ValueError('Evidence experiment is already claimed, started or has results')
        with (evidence / 'launch.started').open('x') as marker:
            marker.write(str(owner) + '\n'); marker.flush(); os.fsync(marker.fileno())


def start(out):
    config = verify_experiment(out)
    if read(out / 'progress.json')['state'] != 'prepared':
        raise ValueError('Comparison must be prepared and never previously launched')
    with (out / 'launch.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if (out / 'launch.started').exists() or (out / 'worker.started').exists():
            raise ValueError('Launch already attempted; automatic restart forbidden')
        owners.adopt(config['service'])
        claim_evidence(Path(config['evidence_experiment']), out)
        command = [config['python'], '-B', '-u', config['driver'], 'worker', '--output', str(out)]
        with (out / 'launch.started').open('x') as marker:
            marker.write(now() + '\n')
        with (out / 'driver.log').open('x') as log:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                cwd=out, start_new_session=True, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
        identity = None
        for _ in range(50):
            if process.poll() is not None:
                raise RuntimeError('Worker exited at launch; inspect driver.log')
            identity = owners.identity(process.pid)
            if identity['cmdline'] == command and identity['pgid'] == process.pid:
                break
            time.sleep(.1)
        else:
            raise RuntimeError('Worker identity not verified')
        save(out / 'process.json', dict(process=identity, launched_at=now(), automatic_restart=False))
        return dict(process=identity, output=str(out))


def write_comparison(out, comparison):
    save(out / 'comparison.json', comparison)
    primary = {arm: report.get('family_metrics', report) for arm, report in comparison['reports'].items()}
    by_arm = {arm: {r['id']: r for r in report['per_sample']} for arm, report in primary.items()}
    with (out / 'per-contract.csv').open('w', newline='', encoding='utf-8-sig') as stream:
        writer = csv.writer(stream)
        writer.writerow(['id', 'truth', *[f'{arm}_{field}' for arm in METHODS for field in ('bucket', 'categories')]])
        for identifier, first in by_arm['ours'].items():
            writer.writerow([identifier, '|'.join(first['truth_categories']),
                *[v for arm in METHODS for v in (by_arm[arm][identifier]['bucket'],
                                                '|'.join(by_arm[arm][identifier]['reported_categories']))]])
    with (out / 'per-class.csv').open('w', newline='', encoding='utf-8-sig') as stream:
        writer = csv.writer(stream); writer.writerow(['method', 'category', 'support', 'TP', 'FP', 'FN', 'precision', 'recall', 'f1'])
        for arm, report in primary.items():
            for label, values in report['standard_metrics']['per_class'].items():
                if values['support'] or values['predicted']:
                    writer.writerow([arm, label, *[values[k] for k in ('support', 'true_positives', 'false_positives',
                                                                       'false_negatives', 'precision', 'recall', 'f1')]])


def worker(out):
    from contract_evidence.runtime.budget import LocalTokenizer
    from contract_evidence.baselines.direct_report import analyze_direct_report, project_direct_report
    from contract_evidence.baselines.elsa_baseline import analyze_elsa_report, project_elsa_report
    progress = dict(state='starting', total=429, finished=0, started_at=now(), process=owners.identity(os.getpid()))

    def publish(**values):
        progress.update(values, updated_at=now()); save(out / 'progress.json', progress)

    try:
        with (out / 'worker.started').open('x') as marker:
            marker.write(now() + '\n')
        config = verify_experiment(out); evidence = Path(config['evidence_experiment'])
        if (evidence / 'launch.started').read_text() != str(out) + '\n':
            raise ValueError('Evidence launch claim belongs to another experiment')
        records = read(evidence / f'inputs/{DATASET}/records.json')
        labels = read(evidence / f'inputs/{DATASET}/labels.json')
        if config.get('evaluation_labels', labels) != labels:
            raise ValueError('Evaluation labels must match frozen original benchmark labels')
        native_labels = expand_native_labels(labels, family_policy=config.get('family_policy'))
        if config.get('family_policy') is not None and (
                config.get('native_labels_sha256') != digest(native_labels)
                or config.get('evaluation_labels_sha256') != digest(labels)
                or config.get('taxonomy_policy') != family_policy_metadata(config['family_policy'])):
            raise ValueError('Frozen family policy or label scope changed')
        tokenizer = LocalTokenizer(config['model_path'])
        if tokenizer.fingerprint != config['tokenizer_sha256']:
            raise ValueError('Tokenizer identity changed')
        proofs = read(out / 'preflight.json')['samples']
        projections, all_rows, result_files = {}, [], {}
        for arm in config['method_order']:
            verify_experiment(out); owners.adopt(config['service'])
            publish(state='running', current_method=arm, current=None)
            rows, reports = [], []
            if arm == 'ours':
                command = ([config['python'], '-B', '-u',
                            str(script_path('run_smartbugs_evidence.py', evidence/'code_snapshot')),
                            '--config', str(evidence / 'config.json'), '--worker']
                           if config.get('fresh_inputs_only') else
                           [config['python'], '-B', '-u', str(evidence / 'run_validation.py'),
                            'worker', '--experiment', str(evidence)])
                with (out / 'ours-worker.log').open('x') as log:
                    subprocess.run(command, check=True, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                   cwd=evidence, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
                for index, record in enumerate(records):
                    path = evidence / f'runs/{DATASET}/evidence_only/{index:06}.json'
                    row = read(path); validate_terminal_row(row, record, config)
                    rows.append(row); reports.append(project_supported_report(row)); result_files[str(path)] = sha(path)
            else:
                for index, record in enumerate(records):
                    verify_experiment(out); owners.adopt(config['service'])
                    publish(current=dict(index=index, id=record['id'], calls=0))
                    path = out / 'runs' / arm / f'{index:06}.json'
                    data = inference_input(record)

                    def analyze(callback):
                        def on_progress(row):
                            callback(row)
                            publish(current=dict(index=index, id=record['id'], calls=row['calls'],
                                usage=row['usage'], phase=(row['ledger'][-1]['phase'] if row['ledger'] else None)))
                        args = dict(call_args(config, tokenizer, labels), on_progress=on_progress)
                        if arm == 'direct':
                            result = analyze_direct_report(data, **args)
                            if result['request_sha256'] != proofs[record['id']]['direct_request_sha256']:
                                raise ValueError('Direct request differs from frozen preflight')
                            return result
                        return analyze_elsa_report(data, **args,
                            tool_reports=read(out / 'inputs' / f'{index:06}.json')['tool_reports'],
                            author_assets=config['author_assets'])

                    initial = dict(mode=arm, model=config['model'], temperature=config.get('temperature', 0), tokenizer_sha256=config['tokenizer_sha256'],
                        findings=[], source_material_sha256=source_material_sha256(record),
                        upstream_cost=dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)))
                    if arm == 'direct':
                        initial['labels_sha256'] = digest(native_labels)
                    row = execute_once(path, record['id'], analyze, initial=initial)
                    validate_terminal_row(row, record, config)
                    reports.append((project_direct_report if arm == 'direct' else project_elsa_report)(row))
                    rows.append(row); result_files[str(path)] = sha(path)
                    publish(finished=len(all_rows) + len(rows), model_calls=sum(r['calls'] for r in all_rows + rows),
                            ledger_cost=ledger_cost(all_rows + rows), last_id=record['id'])
            projections[arm] = reports; all_rows.extend(rows)
            save(out / 'reports' / f'{arm}.json', evaluate_reports(records, reports, labels,
                additional_labels=extra_labels(labels, family_policy=config.get('family_policy')),
                family_policy=config.get('family_policy')))
            publish(finished=len(all_rows), model_calls=sum(r['calls'] for r in all_rows),
                    ledger_cost=ledger_cost(all_rows), completed_methods=list(projections), current=None)
        comparison = score_three_way(records, projections, labels, family_policy=config.get('family_policy'))
        write_comparison(out, comparison)
        verify_experiment(out)
        for path, expected in result_files.items():
            if sha(path) != expected:
                raise ValueError('Result changed after evaluation: ' + path)
        save(out / 'result-manifest.json', dict(samples=143, method_samples=429, files=result_files,
            comparison_sha256=sha(out / 'comparison.json'), cost=ledger_cost(all_rows), completed_at=now()))
        publish(state='completed', finished=429, current_method=None, current=None, finished_at=now(),
                comparison=str(out / 'comparison.json'))
    except BaseException as error:
        publish(state='failed', error=type(error).__name__ + ': ' + str(error), traceback=traceback.format_exc(), finished_at=now())
        raise


def status(out):
    config = read(out / 'config.json'); progress = read(out / 'progress.json')
    if progress.get('current_method') == 'ours':
        progress['evidence_progress'] = read(Path(config['evidence_experiment']) / 'progress.json')
    process = read(out / 'process.json') if (out / 'process.json').exists() else None
    return dict(progress=progress, process_alive=owners.same_process(process['process']) if process else False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('prepare', 'start', 'worker', 'status'))
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--evidence-experiment', type=Path)
    parser.add_argument('--author-audit', type=Path)
    args = parser.parse_args(); out = args.output.resolve()
    if args.command == 'prepare':
        if args.evidence_experiment is None or args.author_audit is None:
            parser.error('prepare requires --evidence-experiment and --author-audit')
        result = prepare(out, args.evidence_experiment, args.author_audit)
    else:
        result = {'start': start, 'worker': worker, 'status': status}[args.command](out)
    if result is not None:
        print(json.dumps(result, ensure_ascii=False), flush=True)


if __name__ == '__main__':
    main()
