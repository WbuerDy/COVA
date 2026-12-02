"""Source-bound reentry proofs; raw compiler and solver artifacts stay local."""
import copy
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import re

from contract_evidence.confirmations._worker import run_worker
from contract_evidence.common.paths import script_path
from contract_evidence.confirmations.static_confirmation import seal

SCHEMA = 'elsa-slither-reentry-v1'
WORKER = script_path('slither_reentry_worker.py')


def analyze_source(source, *, python, solc, timeout=30, max_steps=256, solver_timeout_ms=100):
    if (not isinstance(source, str) or type(max_steps) is not int or max_steps < 0
            or type(solver_timeout_ms) is not int or solver_timeout_ms < 0 or timeout <= 0):
        raise ValueError('Invalid reentry analysis input or budget')
    request = dict(source=source, solc=str(Path(solc).resolve()), max_steps=max_steps, solver_timeout_ms=solver_timeout_ms)
    base = dict(schema=SCHEMA, backend='slither_z3', status='failed', calls=[],
                source_sha256=hashlib.sha256(source.encode()).hexdigest())
    return run_worker(request, base, python=python, worker=WORKER, timeout=timeout, seal=seal,
        subprocess_api=subprocess, os_api=os, signal_api=signal, json_api=json,
        hash_bytes=lambda data: hashlib.sha256(data).hexdigest())


def attach(prepared,artifact,original_reports=None):
    """Only direct SWC107 call bindings may receive a native certificate."""
    audit=prepared['audit'];audit['reentry_confirmation']=dict(status='absent')
    if artifact is None:return prepared
    status='invalid'
    try:
        if (not isinstance(artifact,dict) or artifact.get('schema')!=SCHEMA
                or artifact.get('backend')!='slither_z3'
                or artifact.get('integrity_sha256')!=seal(artifact)['integrity_sha256']):raise ValueError()
        files=audit['aligned']['files']
        if len(files)!=1:raise ValueError()
        filename,file=next(iter(files.items()))
        if artifact.get('source_sha256')!=file['snapshot_id']:
            status='mismatch';raise ValueError()
        if artifact.get('status')!='ok':status='unavailable';raise ValueError()
        if artifact.get('backend_version')!='0.11.5' or artifact.get('solver_version')!='4.15.4':raise ValueError()
        for key in ('compiler_sha256','worker_sha256','dependency_sha256'):
            if not isinstance(artifact.get(key),str) or not re.fullmatch('[0-9a-f]{64}',artifact[key]):raise ValueError()
        if (artifact['worker_sha256']!=hashlib.sha256(WORKER.read_bytes()).hexdigest()
                or artifact['dependency_sha256']!=hashlib.sha256(WORKER.with_name('slither_arithmetic_worker.py').read_bytes()).hexdigest()):
            status='stale_backend';raise ValueError()
        size=len(file['source'].encode())
        def valid_span(row):
            return (isinstance(row,dict) and type(row.get('start')) is int and type(row.get('length')) is int
                    and row['start']>=0 and row['length']>0 and row['start']+row['length']<=size)
        calls={}
        if not isinstance(artifact.get('calls'),list):raise ValueError()
        for row in artifact['calls']:
            if not valid_span(row) or row.get('status') not in ('protected','unknown','not_proven'):raise ValueError()
            key=(row['start'],row['length'])
            if key in calls:raise ValueError()
            if row['status']=='protected':
                witness=row.get('witness',{})
                if (not isinstance(witness,dict) or set(witness)!={'mode','checks','entry_points','state'}
                        or witness.get('mode') not in ('mutex','prepaid_balance')
                        or type(witness.get('checks')) is not int or witness['checks']<=0
                        or not valid_span(witness.get('state')) or not isinstance(witness.get('entry_points'),list)
                        or not witness['entry_points'] or not all(valid_span(p) for p in witness['entry_points'])):raise ValueError()
            calls[key]=row
        anchors={a['id']:a for a in file['index']['anchors']}
        facts={f['id']:f for f in prepared['packet']['evidence']}
        raw_reports={r['id']:r for r in file['integrated']['raw_records']}
        originals={}
        for report in original_reports or []:
            if isinstance(report,dict):originals.setdefault(report.get('id'),[]).append(report)
        from contract_evidence.collection.hypotheses import _direct_grounding
        pending=[]
        for report in facts.values():
            if report.get('kind')!='report' or report.get('category')!='SWC-107':continue
            raw=raw_reports.get(audit['id_maps']['R'].get(report['id']))
            if not raw or raw.get('trigger') or raw.get('state_variables'):continue
            matches=[]
            for oid in report['operation_ids']:
                if facts[oid].get('operation')!='external_call':continue
                path,aid=audit['id_maps']['O'][oid]
                if path!=filename or aid not in anchors:continue
                anchor=anchors[aid]
                start=len(file['source'][:anchor['start']].encode());end=len(file['source'][:anchor['end']].encode())
                row=calls.get((start,end-start))
                if row and row['status']=='protected' and _direct_grounding(raw,anchor,file['index']):matches.append((oid,row))
            if matches:
                # A position/category-only hypothesis leaves mechanism choice
                # to assessment. Preserve the existence of ANY additional
                # report-specific semantics as a restriction, never as proof.
                structural={'id','source','category','snapshot_id','file','status','tool_run_id',
                            'quotes','lines','line','start','length','end','polarity',
                            'parent_report_ids','provenance_status'}
                # Integration intentionally drops unknown report fields. Check
                # the original metadata too, or custom claim semantics could
                # disappear before this restriction is computed.
                source_reports=originals.get(raw['id'],[]) if original_reports is not None else [raw]
                restricted=(len(source_reports)!=1 or any(k not in structural and v not in (None,'',[],{})
                            for source_report in source_reports for k,v in source_report.items()))
                hint='unmodeled_claim' if restricted else 'unspecified'
                pending.append((report,matches,hint))
        attached=set()
        for report,matches,hint in pending:
            report['direct_operation_ids']=[oid for oid,_ in matches]
            report['reentry_scope_hint']=hint
            for oid,row in matches:
                facts[oid]['reentry_check']=dict(backend='slither_z3',version=[0,11,5],solver_version=[4,15,4],
                    status='protected',scope='ether_repeat_withdrawal',protection_kind=row['witness']['mode'])
                attached.add(oid)
        audit['reentry_confirmation']=dict(status='matched',attached_operation_ids=sorted(attached),artifact=copy.deepcopy(artifact))
    except (ValueError,TypeError,KeyError,AttributeError):audit['reentry_confirmation']=dict(status=status)
    return prepared

