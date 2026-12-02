#!/usr/bin/env python3
"""Publish location-corroborated findings using verified candidate and judgment stages."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from contract_evidence.evidence.model import independent_recovery, multiview_report, proposal_corroboration, repair_corroboration, repair_review
from contract_evidence.learning.small_model_training import atomic_json
from scripts.experiments.confirm_ranked_candidates import by_id
from scripts.experiments.run_cluster_audit import read, digest
from scripts.experiments.run_multiview_report import requests, token_hash


def check_source_receipt(job,row,tokenizer):
    if (row['id'] != job['id'] or row['stage'] != 'source' or row['called'] is not True
            or row['prompt_sha256'] != job['prompt_sha256'] or row['input_token_sha256'] != job['input_token_sha256']
            or row['input_tokens'] != len(job['tokens']) or token_hash(row['output_token_ids']) != row['output_token_sha256']
            or tokenizer.decode(row['output_token_ids'],skip_special_tokens=True,clean_up_tokenization_spaces=False) != row['raw']):
        raise ValueError('Source receipt does not match its input and decoded observation')


def check_repair_receipt(cid,material,report,receipt,tokenizer,protocol):
    snapshots = [s['snapshot'] for s in material['sources']]
    findings, error = {}, None
    if material['cards']:
        messages, _ = repair_review.request(material)
        prompt = tokenizer.apply_chat_template(messages,tokenize=False,add_generation_prompt=True)
        length = len(tokenizer.encode(prompt,add_special_tokens=False))
        fits = length + protocol['budget'] <= protocol['engine']['max_model_len']
        if (not receipt or receipt['id'] != cid or receipt['view'] != 'repair'
                or receipt['prompt_sha256'] != sha256(prompt.encode()).hexdigest()
                or receipt['input_tokens'] != length or receipt['called'] != fits):
            raise ValueError('Repair receipt is not bound to its source')
        error = receipt['error']
        if receipt['called'] and not error:
            if receipt['finish_reason'] != 'stop':
                raise ValueError('Unfinished repair counted as valid')
            try:
                findings = repair_review.parse(receipt['raw'],material)
            except ValueError as exc:
                error = str(exc)
    elif receipt is not None:
        raise ValueError('Unexpected repair request for an empty inventory')
    if report != dict(id=cid,snapshots=snapshots,error=error,findings=findings,retained=sorted(findings)):
        raise ValueError('Repair findings differ from the model reply')


def read_repair_witnesses(material, receipt):
    from contract_evidence.evidence.model.repair_witnesses import parse_witnesses
    empty = dict(families={}, rejected=[])
    if not receipt:
        return dict(empty, error=None)
    if receipt['error'] or not receipt['called'] or receipt['finish_reason'] != 'stop':
        return dict(empty, error=receipt['error'] or 'incomplete_response')
    try:
        return dict(parse_witnesses(receipt['raw'], material), error=None)
    except ValueError as exc:
        return dict(empty, error=str(exc))


def projected(material, rows, diagnosis, repair=None, witnesses=None):
    """All row inputs here were produced from the same source material."""
    snapshots = [u['snapshot'] for u in material['sources']]
    base = rows['base']
    factual = dict(rows['factual'],snapshots=snapshots)
    refined = proposal_corroboration.refine_proposals(material, rows['views'], rows['working'], factual, base)
    additions = independent_recovery.recover_omitted(material, rows['views'], rows['differential'], rows['working'],
                  factual, rows['cluster'], rows['ledger']['cluster_ledger'], diagnosis)
    if repair is not None:
        extra = repair_corroboration.corroborate(material,repair,rows['differential'],rows['checks']['attestations'],
                                                  rows['working'],diagnosis)
        for family, finding in extra.items():
            additions.setdefault(family,finding)
    if witnesses is not None:
        from contract_evidence.evidence.model.repair_witness_corroboration import corroborate_witnesses
        extra = corroborate_witnesses(material, witnesses, rows['differential'], rows['checks']['attestations'],
                                      rows['working'], diagnosis)
        for family, finding in extra.items():
            additions.setdefault(family, finding)
        refined['repair_review'] = dict(error=witnesses['error'], rejected=witnesses['rejected'],
            located_witnesses=sum(len(items) for items in witnesses['families'].values()), supported=sorted(extra))
    findings = dict(refined['findings'])
    for family, finding in additions.items():
        findings.setdefault(family, finding)
    families = set(material['cards'])
    if not findings.keys() <= families:
        raise ValueError('Finding outside the candidate inventory')
    previous = set(base['retained'])
    return dict(refined,findings=findings,retained=sorted(findings),unconfirmed=sorted(families-findings.keys()),
                pending={f:v for f,v in refined['pending'].items() if f not in findings},
                refinement=dict(previously_retained=sorted(previous), added=sorted(findings.keys()-previous),
                                withdrawn=sorted(previous-findings.keys())))


def run(args):
    material_path = args.material
    material_hash = digest(material_path)
    sources = by_id(read(material_path))
    paths = {k:getattr(args,k) for k in ('base','views','working','differential','cluster','checks','factual','witnessed')}
    report_hashes = {key:digest(path/'reports.json') for key,path in paths.items()}
    protocols = {key:read(path/'protocol.json') for key,path in paths.items()}
    rows = {key:by_id(read(path/'reports.json')) for key,path in paths.items()}
    for key,protocol in protocols.items():
        if protocol.get('input_sha256',protocol.get('input_digests',{}).get('input')) != material_hash:
            raise ValueError('Source material mismatch in '+key)
    ledger_hash = digest(args.ledger)
    if (protocols['cluster']['ledger_sha256'] != ledger_hash or protocols['checks']['ledger_sha256'] != ledger_hash
            or protocols['working']['input_digests']['ledgers'] != ledger_hash
            or protocols['views']['cluster_reports_sha256'] != report_hashes['cluster']
            or protocols['checks']['proposals_sha256'] != report_hashes['views']
            or protocols['differential']['input_digests']['primary'] != report_hashes['working']
            or protocols['base']['reports_sha256']['cluster'] != report_hashes['cluster']
            or protocols['base']['reports_sha256']['differential'] != report_hashes['differential']
            or protocols['base']['reports_sha256']['base'] != report_hashes['witnessed']
            or protocols['base']['protocol_sha256']['base'] != digest(args.witnessed/'protocol.json')
            or protocols['cluster']['source_reports_sha256'] != report_hashes['factual']
            or protocols['cluster']['source_protocol_sha256'] != digest(args.factual/'protocol.json')
            or protocols['witnessed']['attestation_sha256'] != report_hashes['checks']
            or protocols['witnessed']['multiview_sha256'] != report_hashes['views']):
        raise ValueError('Different upstream evidence stages')
    rows['ledger'] = by_id(read(args.ledger))
    if any(records.keys()!=sources.keys() for records in rows.values()):
        raise ValueError('Contract rosters differ')
    batches = sorted(args.views.glob('source-[0-9]*.json'))
    source_receipts = by_id([r for path in batches for r in read(path)])
    expected_jobs = {i for i,r in sources.items() if r['judgment_material']['cards']}
    if set(source_receipts)!=expected_jobs:
        raise ValueError('Source receipt count differs from eligible materials')
    from transformers import AutoTokenizer
    if digest(args.model/'tokenizer.json') != protocols['views']['tokenizer_sha256']:
        raise ValueError('Different tokenizer from the source review')
    tokenizer = AutoTokenizer.from_pretrained(args.model,local_files_only=True)
    materials = {cid:item['judgment_material'] for cid,item in sources.items()}
    for job in requests('source',materials,{},tokenizer):
        check_source_receipt(job,source_receipts[job['id']],tokenizer)
    repairs = {}
    witnesses = {}
    repair_files = {}
    unique_family = args.unique_family_review
    if unique_family and not args.repair:
        raise ValueError('Unique-family comparison requires repair receipts')
    if args.repair:
        repair_protocol = read(args.repair/'protocol.json')
        if (material_hash not in repair_protocol['inputs'] or repair_protocol['revision'] != protocols['views']['revision']
                or repair_protocol['source_code']['repair_review.py'] != digest(Path(repair_review.__file__))):
            raise ValueError('Repair review uses different materials, model or review procedure')
        repairs = by_id(read(args.repair/'reports.json'))
        if not sources.keys() <= repairs.keys():
            raise ValueError('Missing repair reports')
        batches_repair = sorted(args.repair.glob('repair-[0-9]*.json'))
        receipts_repair = by_id([r for p in batches_repair for r in read(p)])
        repair_files = {p.name:digest(p) for p in [*batches_repair,args.repair/'reports.json',args.repair/'protocol.json']}
        for cid, material in materials.items():
            check_repair_receipt(cid,material,repairs[cid],receipts_repair.get(cid),tokenizer,repair_protocol)
            if not unique_family:
                witnesses[cid] = read_repair_witnesses(material, receipts_repair.get(cid))
    reports = []
    for cid, item in sources.items():
        m = item['judgment_material']
        inputs = {key: records[cid] for key,records in rows.items()}
        receipt = source_receipts.get(cid)
        diagnosis = None
        if receipt and receipt['called'] and receipt['finish_reason']=='stop' and not inputs['views']['errors'].get('source'):
            diagnosis = multiview_report.source_diagnosis(receipt['raw'],m)
        if inputs['views']['views']['source'] != ([diagnosis['lead']] if diagnosis else []):
            raise ValueError('Source diagnosis differs from fused report for '+cid)
        reports.append(projected(m, inputs, diagnosis, repairs.get(cid) if unique_family else None, witnesses.get(cid)))
    code_files = [Path(__file__),Path(proposal_corroboration.__file__),Path(independent_recovery.__file__)]
    if args.repair:
        code_files.append(Path(repair_corroboration.__file__))
        if not unique_family:
            from contract_evidence.evidence.model import repair_witness_corroboration, repair_witnesses
            code_files.extend([Path(repair_witness_corroboration.__file__), Path(repair_witnesses.__file__)])
    protocol = dict(schema='location-corroborated-publication-v1',contracts=len(reports),
        input_sha256=material_hash,ledger_sha256=ledger_hash,upstream_reports=report_hashes,
        upstream_protocols={k:digest(p/'protocol.json') for k,p in paths.items()},
        source_receipts={p.name:digest(p) for p in batches},repair_files=repair_files,
        code_sha256={p.name:digest(p) for p in code_files},findings=sum(len(r['retained']) for r in reports))
    if args.verify_run:
        if read(args.verify_run/'reports.json')!=reports or read(args.verify_run/'protocol.json')!=protocol:
            raise ValueError('Published evidence differs from verified replay')
    else:
        out = args.output.resolve()
        out.parent.mkdir(parents=True,exist_ok=True)
        if out.exists():
            raise FileExistsError(out)
        with TemporaryDirectory(dir=out.parent) as tmp:
            ready=Path(tmp)/'publication'
            ready.mkdir()
            atomic_json(ready/'reports.json',reports)
            atomic_json(ready/'protocol.json',protocol)
            ready.rename(out)
    print(len(reports),'contracts,',protocol['findings'],'published families',flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('material','ledger','base','views','working','differential','cluster','checks','factual','witnessed','model'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--repair',type=Path,help='Optional independent 14B repair-review run')
    p.add_argument('--unique-family-review', action='store_true', help='Reproduce the earlier whole-reply parsing comparison')
    output=p.add_mutually_exclusive_group(required=True)
    output.add_argument('--output',type=Path)
    output.add_argument('--verify-run',type=Path)
    run(p.parse_args())
