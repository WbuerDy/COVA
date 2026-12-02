"""Source-bound arithmetic proofs; raw compiler and solver artifacts stay local."""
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

SCHEMA = 'elsa-slither-arithmetic-v1'
WORKER = script_path('slither_arithmetic_worker.py')


def analyze_source(source, *, python, solc, timeout=30, max_steps=256, solver_timeout_ms=100):
    if (not isinstance(source, str) or type(max_steps) is not int or max_steps < 0
            or type(solver_timeout_ms) is not int or solver_timeout_ms < 0 or timeout <= 0):
        raise ValueError('Invalid arithmetic analysis input or budget')
    request = dict(source=source, solc=str(Path(solc).resolve()), max_steps=max_steps, solver_timeout_ms=solver_timeout_ms)
    base = dict(schema=SCHEMA, backend='slither_z3', status='failed', findings=[],
                source_sha256=hashlib.sha256(source.encode()).hexdigest())
    return run_worker(request, base, python=python, worker=WORKER, timeout=timeout, seal=seal,
        subprocess_api=subprocess, os_api=os, signal_api=signal, json_api=json,
        hash_bytes=lambda data: hashlib.sha256(data).hexdigest())


def attach(prepared, artifact):
    """Project exact positive proofs and independently bind native call sites."""
    audit = prepared['audit']
    audit['arithmetic_confirmation'] = dict(status='absent')
    if artifact is None:
        return prepared
    status = 'invalid'
    try:
        if (not isinstance(artifact, dict) or artifact.get('schema') != SCHEMA
                or artifact.get('backend') != 'slither_z3'
                or artifact.get('integrity_sha256') != seal(artifact)['integrity_sha256']):
            raise ValueError()
        files = audit['aligned']['files']
        if len(files) != 1:
            raise ValueError()
        filename, file = next(iter(files.items()))
        if artifact.get('source_sha256') != file['snapshot_id']:
            status = 'mismatch'
            raise ValueError()
        if artifact.get('status') != 'ok':
            status = 'unavailable'
            raise ValueError()
        if artifact.get('backend_version') != '0.11.5' or artifact.get('solver_version') != '4.15.4':
            raise ValueError()
        if not all(isinstance(artifact.get(k), str) and re.fullmatch('[0-9a-f]{64}', artifact[k])
                   for k in ('compiler_sha256', 'worker_sha256')):
            raise ValueError()
        if artifact['worker_sha256'] != hashlib.sha256(WORKER.read_bytes()).hexdigest():
            status = 'stale_backend'
            raise ValueError()
        size = len(file['source'].encode())
        def valid_span(row):
            return (isinstance(row, dict) and type(row.get('start')) is int and type(row.get('length')) is int
                    and row['start'] >= 0 and row['length'] > 0 and row['start'] + row['length'] <= size)
        findings = {}
        if not isinstance(artifact.get('findings'), list):
            raise ValueError()
        for row in artifact['findings']:
            if (not valid_span(row) or row.get('kind') not in ('operation', 'call')
                    or row.get('status') not in ('all_values_in_range', 'not_proven', 'unknown')
                    or type(row.get('queries')) is not int or row['queries'] < 0):
                raise ValueError()
            if row['status'] == 'all_values_in_range':
                if row['queries'] < 1:
                    raise ValueError()
                if row['kind'] == 'operation' and (row.get('operator') not in ('+', '-')
                        or type(row.get('bits')) is not int or not 8 <= row['bits'] <= 256 or row['bits'] % 8):
                    raise ValueError()
                if row['kind'] == 'call' and not valid_span(row.get('target')):
                    raise ValueError()
            key = (row['start'], row['length'], row['kind'])
            if key in findings:
                raise ValueError()
            findings[key] = row
        packet = prepared['packet']
        anchors = {a['id']: a for a in file['index']['anchors']}
        operations = {f['id']: f for f in packet['evidence'] if f.get('kind') == 'operation'}
        matches = {}
        direct_anchors = {}
        from contract_evidence.source.source_index import _mask, _range_lines
        for oid, fact in operations.items():
            kind = 'operation' if fact.get('operation') == 'arithmetic' else 'call' if fact.get('operation') == 'call' else None
            path, aid = audit['id_maps']['O'][oid]
            if kind is None or path != filename or aid not in anchors:
                continue
            anchor = anchors[aid]
            start = len(file['source'][:anchor['start']].encode())
            end = len(file['source'][:anchor['end']].encode())
            row = findings.get((start, end-start, kind))
            if row is None and kind == 'operation':
                # Lexical indexing includes "return " in an arithmetic anchor;
                # SlithIR points to its exact expression. Only strip that
                # syntactic wrapper, never accept a nearby contained operation.
                candidates=[]
                for native in findings.values():
                    if native['kind']!='operation' or native['start']+native['length']!=end or native['start']<=start:
                        continue
                    char_start=len(file['source'].encode()[:native['start']].decode())
                    if _mask(file['source'][anchor['start']:char_start]).strip()=='return':
                        candidates.append((native,dict(anchor,start=char_start,
                            lines=_range_lines(file['index']['line_starts'],char_start,anchor['end']))))
                if len(candidates)==1:
                    row,anchor=candidates[0]
            if row is not None:
                matches[oid] = row
                direct_anchors[oid] = anchor
        from contract_evidence.collection.hypotheses import _direct_grounding
        raw_reports = {r['id']: r for r in file['integrated']['raw_records']}
        updates = []
        for fact in packet['evidence']:
            if fact.get('kind') != 'report' or fact.get('category') != 'SWC-101':
                continue
            raw = raw_reports.get(audit['id_maps']['R'].get(fact['id']))
            if not raw or raw.get('trigger') or raw.get('state_variables'):
                continue
            owners = [set(c['evidence_ids']) for c in packet['candidates'] if fact['id'] in c['evidence_ids']]
            allowed = set.intersection(*owners) if owners else set()
            direct = []
            for oid, row in matches.items():
                if oid not in allowed:
                    continue
                if _direct_grounding(raw, direct_anchors[oid], file['index']):
                    direct.append(oid)
            bound = list(fact['operation_ids'])
            new_binding = False
            if not bound:
                # The lexical arithmetic aligner omits library call anchors.
                # Native call identity is independent of the safety result.
                calls = [oid for oid in direct if matches[oid]['kind'] == 'call' and valid_span(matches[oid].get('target'))]
                if len(calls) == 1:
                    bound = calls
                    new_binding = True
            direct = [oid for oid in direct if oid in bound]
            def proved(oid):
                row=matches[oid]
                # A safe outer result cannot hide wrap in an inner expression.
                contained=[r for r in findings.values() if row['start']<=r['start']
                           and r['start']+r['length']<=row['start']+row['length']]
                return bool(contained) and all(r['status']=='all_values_in_range' for r in contained)
            positive = [oid for oid in direct if proved(oid)]
            if positive or new_binding:
                updates.append((fact, bound, direct, positive, new_binding))
        attached = set()
        for fact, bound, direct, positive, new_binding in updates:
            fact['direct_operation_ids'] = direct
            if new_binding:
                fact['operation_ids'] = bound
                fact['alignment'] = 'aligned'
            for oid in positive:
                operations[oid]['arithmetic_check'] = dict(backend='slither_z3', version=[0,11,5],
                    solver_version=[4,15,4], status='all_values_in_range', scope='entry_arithmetic_range')
                attached.add(oid)
        facts = {f['id']: f for f in packet['evidence']}
        changed_reports = {f['id'] for f, _, _, _, new in updates if new}
        for candidate in packet['candidates']:
            reports = [facts[k] for k in candidate['evidence_ids'] if facts[k]['kind']=='report']
            if (changed_reports & {r['id'] for r in reports}
                    and all(r.get('alignment')=='aligned' for r in reports)):
                candidate['alignment']='aligned'
        audit['arithmetic_confirmation'] = dict(status='matched', attached_operation_ids=sorted(attached),
            bound_report_ids=sorted(changed_reports), artifact=copy.deepcopy(artifact))
    except (ValueError, TypeError, KeyError, AttributeError):
        audit['arithmetic_confirmation'] = dict(status=status)
    return prepared
