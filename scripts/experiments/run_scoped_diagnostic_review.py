"""Extend a sealed Solidity review with independently corroborated in-scope compiler properties."""
import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from contract_evidence.evidence.model import scoped_diagnostics, checked_witness_review
from contract_evidence.learning.small_model_training import atomic_json
from scripts.experiments.run_cluster_audit import digest, read
from scripts.experiments import scoped_source_jobs, scoped_retry_jobs


def index(rows):
    result = {r['id']: r for r in rows}
    if len(result) != len(rows):
        raise ValueError('Duplicate contract ID')
    return result


def jobs_digest(jobs):
    return sha256((json.dumps(jobs, sort_keys=True, ensure_ascii=False, indent=2, allow_nan=False)+'\n').encode()).hexdigest()


def model_receipts(path, jobs, allow_incomplete=False):
    if path is None:
        raise ValueError('A sealed model run is required')
    proto, complete = read(path/'protocol.json'), read(path/'complete.json')
    if proto['jobs_sha256'] != jobs_digest(jobs) or digest(path/'protocol.json') != complete['protocol_sha256']:
        raise ValueError('Review receipts do not describe these jobs')
    batches = {p.name: digest(p) for p in sorted(path.glob('review-*.json'))}
    if batches != complete['batches']:
        raise ValueError('Modified raw model response')
    rows = [r for name in batches for r in read(path/name)]
    if [(r['id'],r['view']) for r in rows] != [(r['id'],r['view']) for r in jobs]:
        raise ValueError('Mismatched model job ledger')
    if not allow_incomplete and any(not r['called'] or r['error'] or r['finish_reason'] != 'stop' for r in rows):
        raise ValueError('Unfinished model calls must be resolved before publication')
    return {(r['id'],r['view']):r for r in rows}


def incomplete(receipt):
    return not receipt['called'] or bool(receipt['error']) or receipt['finish_reason'] != 'stop'


def save_jobs(path, jobs):
    if path.exists() and read(path) != jobs:
        raise ValueError('An existing job ledger differs')
    atomic_json(path,jobs)


def validated_scope(path):
    scope = [] if path is None else read(path)
    if not isinstance(scope, list) or any(not isinstance(code,str) for code in scope) or len(set(scope)) != len(scope):
        raise ValueError('Expected a list of distinct SWC IDs')
    return sorted(scope)


def load_raw(args, row):
    if row.get('input'):
        path = ROOT / row['input']
    elif args.raw_dir:
        path = args.raw_dir / (row['id'] + '.json')
    else:
        raise ValueError('Supply the original --raw-dir for the requested source verification')
    if digest(path) != row['input_sha256']:
        raise ValueError('Static evidence hash differs for '+row['id'])
    raw = read(path)
    if raw['id'] != row['id']:
        raise ValueError('Static evidence ID differs')
    return raw


def recheck_citations(args, candidates, materials, reports):
    output, proofs = [], {}
    for report in reports:
        cid = report['id']
        if checked_witness_review.suggest(report):
            raw = load_raw(args,candidates[cid])
            refuted = checked_witness_review.refute(raw,materials[cid]['judgment_material'],report)
            if refuted:
                report = deepcopy(report)
                for category, proof in refuted.items():
                    report['findings'].pop(category)
                    report['retained'].remove(category)
                    if category not in report['unconfirmed']:
                        report['unconfirmed'].append(category)
                    report['pending'][category] = dict(reason='previous_citation_proves_protection',proof=proof)
                proofs[cid] = refuted
        output.append(report)
    return output, proofs


def run(args):
    scope = validated_scope(args.scope)
    checks = scoped_diagnostics.active_checks(scope)
    candidates = read(args.candidates)
    materials = read(args.material)
    reports = read(args.base_run/'reports.json')
    candidate_index, material_index, report_index = map(index, (candidates, materials, reports))
    if not candidate_index.keys() == material_index.keys() == report_index.keys():
        raise ValueError('Candidate, evidence and report rosters differ')
    material_hash = digest(args.material)
    if material_hash != read(args.base_run/'protocol.json')['input_sha256']:
        raise ValueError('Published report came from different judgment material')
    for cid, row in candidate_index.items():
        material = material_index[cid]['judgment_material']
        families = {entry['family'] for entry in row['categories']}
        report = report_index[cid]
        if (families != set(material['cards']) or report['snapshots'] != [s['snapshot'] for s in material['sources']]
                or set(report['findings']) != set(report['retained']) or not set(report['retained']) <= families):
            raise ValueError('Mismatched frozen candidate, source or finding in '+cid)
    protocol = dict(schema='scoped-diagnostic-publication-v1', audit_scope=scope, checks=checks,
                    material_sha256=material_hash, candidates_sha256=digest(args.candidates),
                    reports_sha256=digest(args.base_run/'reports.json'), base_protocol_sha256=digest(args.base_run/'protocol.json'),
                    contracts=len(candidates), decision='native site + blind source nomination + targeted confirmation')
    code = [Path(__file__),Path(scoped_source_jobs.__file__),Path(scoped_retry_jobs.__file__),Path(scoped_diagnostics.__file__),Path(checked_witness_review.__file__)]
    source_rejections, staged, tasks, targets = {}, {}, {}, []
    if checks:
        source_jobs = scoped_source_jobs.build(materials, scope)
        receipts = model_receipts(args.source_run,source_jobs,allow_incomplete=True)
        interrupted = {cid for (cid,_),r in receipts.items() if incomplete(r)}
        retry_jobs = scoped_retry_jobs.build(materials,scope,interrupted)
        if args.prepare_retry:
            save_jobs(args.prepare_retry,retry_jobs)
            print(f'{len(interrupted)} incomplete source reviews; {len(retry_jobs)} property queries',flush=True)
            return
        retries = model_receipts(args.retry_run,retry_jobs) if retry_jobs else {}
        protocol['source_retries'] = len(retries)
        if retries:
            protocol['retry_receipt_sha256'] = digest(args.retry_run/'complete.json')
            if read(args.retry_run/'protocol.json')['revision'] != read(args.source_run/'protocol.json')['revision']:
                raise ValueError('Changed model revision on retry')
        from contract_evidence.collection import compiler_diagnostic_witnesses as compiler, declaration_witnesses as decl
        from contract_evidence.evidence.model import diagnostic_confirmation as confirm, diagnostic_publication as publish
        code += [Path(m.__file__) for m in (compiler,decl,confirm,publish)]
        protocol['source_receipt_sha256'] = digest(args.source_run/'complete.json')
        for cid, row in candidate_index.items():
            raw = load_raw(args,row)
            material = material_index[cid]['judgment_material']
            if cid in interrupted:
                parts = [scoped_diagnostics.parse_source(retries[cid,cat]['raw'],material,[cat]) for cat in checks]
                source = {k:[v for part in parts for v in part[k]] for k in ('observations','rejected')}
            else:
                source = scoped_diagnostics.parse_source(receipts[cid,'source']['raw'],material,scope)
            source_rejections[cid] = source['rejected']
            native = decl.collect_declaration_witnesses(raw,checks) + compiler.collect_compiler_witnesses(raw,checks)
            sites = publish.assemble(raw, material, native, source['observations'])
            staged[cid] = sites
            for category, group in sorted(sites.items()):
                for start in range(0, len(group), 8):
                    chunk = group[start:start+8]
                    view = f'{category}-{start:04}'
                    messages, schema = confirm.request(material, category, chunk)
                    targets.append(dict(id=cid,view=view,messages=messages,schema=schema,budget=1536))
                    tasks[cid,view] = category,chunk
    if args.prepare_target or args.prepare_retry or (args.prepare_target_retry and not checks):
        destination = args.prepare_target or args.prepare_retry or args.prepare_target_retry
        save_jobs(destination,targets)
        print(f'{len(targets)} targeted review jobs from {len(candidates)} contracts',flush=True)
        return
    directory = args.output or args.verify_run
    protocol.update(target_jobs=len(targets), source_jobs=len(materials) if checks else 0,
                    code_sha256={p.name:digest(p) for p in code})
    site_audit = {}
    if checks:
        receipts = model_receipts(args.target_run,targets,allow_incomplete=True)
        retry_tasks, retry_jobs = {}, []
        for (cid,view),(category,chunk) in tasks.items():
            if incomplete(receipts[cid,view]):
                for n,site in enumerate(chunk,1):
                    key = cid,f'{view}-site{n}'
                    messages,schema = scoped_retry_jobs.target_request(material_index[cid]['judgment_material'],category,site)
                    retry_jobs.append(dict(id=cid,view=key[1],messages=messages,schema=schema,budget=512))
                    retry_tasks[key] = category,site
        if args.prepare_target_retry:
            save_jobs(args.prepare_target_retry,retry_jobs)
            print(f'{len(retry_jobs)} single-site targeted review retries',flush=True)
            return
        retry_receipts = model_receipts(args.target_retry_run,retry_jobs) if retry_jobs else {}
        protocol['target_retries'] = len(retry_jobs)
        if retry_jobs:
            protocol['target_retry_receipt_sha256'] = digest(args.target_retry_run/'complete.json')
            if read(args.target_retry_run/'protocol.json')['revision'] != read(args.target_run/'protocol.json')['revision']:
                raise ValueError('Changed target retry weights')
        if read(args.source_run/'protocol.json')['revision'] != read(args.target_run/'protocol.json')['revision']:
            raise ValueError('Review stages used different weights')
        protocol['target_receipt_sha256'] = digest(args.target_run/'complete.json')
        confirmations = {cid:{} for cid in candidate_index}
        for key,(category,chunk) in tasks.items():
            if not incomplete(receipts[key]):
                confirmations[key[0]].setdefault(category,[]).extend(confirm.parse(receipts[key]['raw'],category,chunk))
        for key,(category,site) in retry_tasks.items():
            decisions = scoped_retry_jobs.parse_target(retry_receipts[key]['raw'],category,site)
            confirmations[key[0]].setdefault(category,[]).extend(decisions)
        published = {}
        for cid, row in candidate_index.items():
            published[cid] = publish.publish(row,report_index[cid],staged[cid],confirmations[cid])
            site_audit[cid] = dict(sites=staged[cid], confirmed=confirmations[cid], rejected_source=source_rejections[cid])
        candidates = [published[r['id']][0] for r in candidates]
        reports = [published[r['id']][1] for r in reports]
    reports, counterevidence = recheck_citations(args,candidate_index,material_index,reports)
    protocol['counterevidence'] = counterevidence
    outputs = {'candidates.json':candidates,'reports.json':reports,'protocol.json':protocol}
    if checks:
        outputs['review-sites.json'] = site_audit
    if args.output:
        directory.mkdir(parents=True,exist_ok=False)
    for name, value in outputs.items():
        if args.output:
            atomic_json(directory/name,value)
        elif value != read(directory/name):
            raise ValueError('Reconstructed publication differs: '+name)
    print(f"{len(reports)} reports, {len(checks)} scoped checks, {len(targets)} targeted reviews",flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('candidates','base-run','material','scope','raw-dir','source-run','target-run','retry-run','target-retry-run'):
        p.add_argument('--'+name,type=Path,required=name in ('candidates','base-run','material'))
    mode = p.add_mutually_exclusive_group(required=True)
    for name in ('output','verify-run','prepare-target','prepare-retry','prepare-target-retry'):
        mode.add_argument('--'+name,type=Path)
    run(p.parse_args())
