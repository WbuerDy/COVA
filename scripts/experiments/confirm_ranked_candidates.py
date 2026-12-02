#!/usr/bin/env python3
"""Recheck the leading diagnosis of an independent ranked list against an existing source audit."""
import argparse
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from contract_evidence.evidence.model import factual_review as review, family_report, ranked_review
from contract_evidence.learning.small_model_training import atomic_json
from scripts.experiments.run_factual_review import generate


def read(path):
    return json.loads(path.read_bytes())


def by_id(rows):
    indexed = {row['id']:row for row in rows}
    if len(rows) != len(indexed):
        raise ValueError('Duplicate contract records')
    return indexed


def rank_and_confirm(rank_jobs, order, model, tokenizer, capacity, out_dir, reports, materials, fact_tokens):
    rankings = generate(rank_jobs, model, tokenizer, capacity, out_dir, 'rank-list')
    results = {cid:dict(id=cid, base_retained=r['retained'], ranked=[], confirmation='no_additional_lead',
                        errors=dict(r['errors'])) for cid,r in reports.items()}
    confirmations = []
    for (cid, _), receipt in rankings.items():
        item = results[cid]
        if receipt['error']:
            item['errors']['rank_list'] = receipt['error']
            continue
        try:
            item['ranked'] = family_report.parse_report(receipt['raw'], order[cid])['retained']
        except ValueError as exc:
            item['errors']['rank_list'] = str(exc)
            continue
        if item['ranked'] and item['ranked'][0] not in item['base_retained']:
            family = item['ranked'][0]
            old = reports[cid]
            if family == old['lead'] and 'confirm' not in old['errors']:
                item['confirmation'] = 'already_unresolved'
            else:
                confirmations.append(((cid,family), review.confirmation_messages(materials[cid], family),
                                      review.CONFIRM_SCHEMA, fact_tokens))
    receipts = generate(confirmations, model, tokenizer, capacity, out_dir, 'confirm-rank')
    for (cid, _), entry in receipts.items():
        item = results[cid]
        item['confirmation'] = 'unresolved'
        if entry['error']:
            item['errors']['confirm_rank'] = entry['error']
            continue
        lines = {int(n) for unit in materials[cid]['sources'] for n in unit['lines']}
        try:
            if review.parse_confirmation(entry['raw'], lines):
                item['confirmation'] = 'supported'
        except ValueError as exc:
            item['errors']['confirm_rank'] = str(exc)
    for cid,item in results.items():
        first = next(iter(item['ranked']), None)
        kept = review.final_families(item['base_retained'], first, item['confirmation']=='supported')
        item.update(retained=kept, unconfirmed=sorted(set(materials[cid]['cards']) - set(kept)))
    return results


def resolve_disagreements(results, source_reports, materials, model, tokenizer, capacity, out_dir, budget):
    jobs = []
    valid_refs = {}
    for cid, item in results.items():
        old = source_reports[cid]
        first = next(iter(item['ranked']), None)
        known = review.final_families(old['retained'], first, item['confirmation'] == 'supported')
        if item['base_retained'] != old['retained'] or known != item['retained']:
            raise ValueError('Inconsistent ranked report for ' + cid)
        item['before_disputes'] = known
        item['disputes'] = {}
        candidates = {f for f in (old['lead'], first) if f is not None}
        for family in sorted(candidates - set(known)):
            key = cid,family
            messages, valid_refs[key] = ranked_review.disputed_messages(materials[cid], family)
            jobs.append((key,messages,ranked_review.DISPUTE_SCHEMA,budget))
    answers = generate(jobs, model, tokenizer, capacity, out_dir, 'disputes')
    for key, entry in answers.items():
        cid,family = key
        item = results[cid]
        accepted = False
        if entry['error']:
            item['errors']['dispute_' + family] = entry['error']
        else:
            try:
                accepted = ranked_review.confirmed_dispute(entry['raw'], valid_refs[key])
            except ValueError as exc:
                item['errors']['dispute_' + family] = str(exc)
        item['disputes'][family] = accepted
    for cid,item in results.items():
        confirmed = {f for f, positive in item['disputes'].items() if positive}
        kept = sorted(set(item['before_disputes']) | confirmed)
        item.update(retained=kept, unconfirmed=sorted(set(materials[cid]['cards']) - set(kept)))


def run(args):
    from transformers import AutoTokenizer
    from vllm import LLM
    previous = read(args.source_review/'protocol.json')
    input_hash = sha256(args.input.read_bytes()).hexdigest()
    if previous['input_sha256'] != input_hash or previous['schema'] != 'source findings and independently confirmed leading diagnosis':
        raise ValueError('Source audit does not match the supplied input or protocol')
    materials = {cid:r['judgment_material'] for cid,r in by_id(read(args.input)).items()}
    records = by_id(read(args.records))
    reports_file = args.source_review/'reports.json'
    reports = by_id(read(reports_file))
    if set(materials) != set(records) or set(reports) != set(records):
        raise ValueError('Every source record and source audit must match a candidate record')
    model_path = args.model.resolve(strict=True)
    identity = model_path/'verified-manifest.json'
    revision = read(identity).get('revision') if identity.exists() else None
    if previous['revision'] and revision != previous['revision']:
        raise ValueError('Model revision differs from the source audit')
    tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True)
    rank_jobs = []
    order = {}
    for cid, material in materials.items():
        report = reports[cid]
        kept = review.final_families(report['source_families'], report['lead'], report['lead_confirmed'])
        if (kept != report['retained'] or not set(kept) <= material['cards'].keys()
                or set(report['unconfirmed']) != set(material['cards']) - set(kept)):
            raise ValueError('Inconsistent source audit for ' + cid)
        messages, families = ranked_review.ranked_messages(material, records[cid])
        if families:
            order[cid] = families
            max_list = len(tokenizer.encode(json.dumps({'retained':families}), add_special_tokens=False))
            rank_jobs.append(((cid,'ranked'), messages, family_report.report_schema(families), max(192,2*max_list+32)))
    args.output.mkdir(parents=True, exist_ok=False)
    settings = previous['engine']
    protocol = dict(model=str(model_path), revision=revision, engine=settings, temperature=0,
                    versions={p:version(p) for p in ('torch','vllm','transformers')},
                    input_sha256=input_hash, records_sha256=sha256(args.records.read_bytes()).hexdigest(),
                    source_reports_sha256=sha256(reports_file.read_bytes()).hexdigest(), rank_system=ranked_review.INSTRUCTION,
                    confirmation_system=review.CONFIRM_INSTRUCTION, dispute_system=ranked_review.DISPUTE_INSTRUCTION, records=len(records), pairs=sum(len(m['cards']) for m in materials.values()),
                    code_sha256={p.name:sha256(p.read_bytes()).hexdigest() for p in
                                 (Path(__file__),Path(ranked_review.__file__),Path(review.__file__),Path(family_report.__file__))})
    atomic_json(args.output/'protocol.json',protocol)
    model = LLM(model=str(model_path), **settings) if rank_jobs else None
    capacity = settings['max_model_len']
    if args.ranked_review:
        earlier = read(args.ranked_review/'protocol.json')
        for field in ('input_sha256','records_sha256','source_reports_sha256','revision','rank_system','confirmation_system'):
            if earlier[field] != protocol[field]:
                raise ValueError('Rank receipts do not match the source audit')
        ranked_path = args.ranked_review/'reports.json'
        results = by_id(read(ranked_path))
        if set(results) != set(materials):
            raise ValueError('Incomplete ranked reports')
        protocol['ranked_reports_sha256'] = sha256(ranked_path.read_bytes()).hexdigest()
        atomic_json(args.output/'protocol.json',protocol)
    else:
        results = rank_and_confirm(rank_jobs, order, model, tokenizer, capacity, args.output,
                                   reports, materials, previous['fact_tokens'])
    resolve_disagreements(results, reports, materials, model, tokenizer, capacity, args.output, previous['fact_tokens'])
    atomic_json(args.output/'reports.json',list(results.values()))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True, type=Path)
    parser.add_argument('--records', required=True, type=Path)
    parser.add_argument('--model', required=True, type=Path)
    parser.add_argument('--source-review', required=True, type=Path)
    parser.add_argument('--ranked-review', type=Path, help='Reuse matching ranked reports before resolving disputed leads')
    parser.add_argument('--output', required=True, type=Path)
    run(parser.parse_args())
