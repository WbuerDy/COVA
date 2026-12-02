#!/usr/bin/env python3
"""Audit Stage 1 candidates, optionally rechecking an existing source and ranked review."""
import argparse
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from contract_evidence.common.schema import strict_json
from contract_evidence.learning.small_model_training import atomic_json
from scripts.experiments.confirm_ranked_candidates import by_id
from scripts.experiments.run_factual_review import generate


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def read(path):
    return strict_json(path.read_text(encoding='utf-8'))


def citation_lines(refs, card, valid):
    """Resolve old line and excerpt citations to navigational cues in their original snapshot."""
    lines = set()
    for ref in refs:
        if not isinstance(ref, str) or len(ref) < 2 or not ref[1:].isascii() or not ref[1:].isdecimal():
            continue
        n = int(ref[1:])
        if ref[0] == 'E' and 1 <= n <= len(card['sites']):
            n = card['sites'][n-1]['line']
        elif ref[0] != 'L':
            continue
        if n in valid:
            lines.add(n)
    return sorted(lines)


def archived_citations(materials, sources, finals, source_dir, final_dir):
    hashes = {}
    patterns = [(source_dir,'rank'), (source_dir,'confirm'), (final_dir,'confirm-rank'), (final_dir,'disputes')]
    valid = {cid:{int(k) for unit in m['sources'] for k in unit['lines']} for cid,m in materials.items()}
    for directory, stage in patterns:
        for path in sorted(directory.glob(stage+'-[0-9]*.json')):
            hashes[stage+'/'+path.name] = digest(path)
            for row in read(path):
                if not row['called'] or row['error'] or row['finish_reason'] != 'stop':
                    continue
                cid = row['id']
                if cid not in materials:
                    raise ValueError('Foreign upstream receipt')
                try:
                    obj = strict_json(row['raw'])
                except ValueError:
                    continue
                if not isinstance(obj,dict):
                    continue
                family = obj.get('lead') if stage == 'rank' else row['view']
                if family not in finals[cid]['retained']:
                    continue
                card = materials[cid]['cards'][family]
                if stage == 'rank' and family == sources[cid]['lead']:
                    lines, description = [obj['line']], obj['observation']
                elif stage in ('confirm','confirm-rank') and obj.get('decision') == 'supported':
                    lines, description = [obj['line']], obj['evidence']
                elif stage == 'disputes' and finals[cid]['disputes'].get(family) and obj.get('verdict')=='supported':
                    lines = citation_lines(obj['support'], card, valid[cid])
                    description = 'Previously cited source excerpt; recheck the mechanism and consequence.'
                else:
                    continue
                cues = sources[cid].setdefault('audit_citations', {}).setdefault(family, [])
                for n in lines:
                    if type(n) is int and n in valid[cid]:
                        cues.append(dict(operation=n,consequence=None,observation=description,origin=stage))
    return hashes


def load_inputs(args):
    from contract_evidence.evidence.model import cluster_audit
    input_rows = by_id(read(args.input))
    ledger_rows = by_id(read(args.ledgers)) if args.ledgers else input_rows
    if bool(args.source_review) != bool(args.ranked_review):
        raise ValueError('Supply both prior review directories or neither')
    materials = {cid:row['judgment_material'] for cid,row in input_rows.items()}
    ledgers = {cid:row['cluster_ledger'] for cid,row in ledger_rows.items()}
    hashes = dict(input_sha256=digest(args.input), ledger_sha256=digest(args.ledgers or args.input),
                  upstream_citation_receipts={})
    if args.source_review:
        source_file, ranked_file = args.source_review/'reports.json', args.ranked_review/'reports.json'
        source_manifest, ranked_manifest = args.source_review/'protocol.json', args.ranked_review/'protocol.json'
        source_protocol, ranked_protocol = read(source_manifest), read(ranked_manifest)
        hashes.update(source_reports_sha256=digest(source_file), ranked_reports_sha256=digest(ranked_file),
                      source_protocol_sha256=digest(source_manifest), ranked_protocol_sha256=digest(ranked_manifest))
        if (any(p['input_sha256'] != hashes['input_sha256'] for p in (source_protocol,ranked_protocol))
                or ranked_protocol['source_reports_sha256'] != hashes['source_reports_sha256']):
            raise ValueError('Prior reviews are from different candidate inputs or source reports')
        sources, finals = by_id(read(source_file)), by_id(read(ranked_file))
    else:
        source_protocol, ranked_protocol = {}, {}
        sources = {cid:dict(facts=[],mapping={}) for cid in materials}
        finals = {cid:dict(retained=[],unconfirmed=sorted(m['cards'])) for cid,m in materials.items()}
    if not materials.keys() == ledgers.keys() == sources.keys() == finals.keys():
        raise ValueError('Contract identifiers differ across review inputs')
    for cid, material in materials.items():
        ledger = ledgers[cid]
        families = set(material['cards'])
        identities = [(unit['file'],unit['snapshot']) for unit in material['sources']]
        if (ledger['schema'] != 'cluster-ledger-v1' or set(ledger['families']) != families or
                identities != [(s['file'],s['snapshot']) for s in ledger['sources']]):
            raise ValueError('Stage 1 cluster or source identity mismatch for ' + cid)
        before = set(finals[cid]['retained'])
        if not before <= families or set(finals[cid]['unconfirmed']) != families-before:
            raise ValueError('Prior report does not match the frozen candidate inventory')
    if args.source_review:
        hashes['upstream_citation_receipts'] = archived_citations(materials,sources,finals,args.source_review,args.ranked_review)
    plans = {cid:cluster_audit.build_tasks(m,ledgers[cid],sources[cid],finals[cid]) for cid,m in materials.items()}
    return materials,ledgers,finals,plans,hashes,source_protocol,ranked_protocol


def replay(jobs, tokenizer, directory, stage, context):
    rows = [r for path in sorted(directory.glob(stage+'-[0-9]*.json')) for r in read(path)]
    if len(rows) != len(jobs):
        raise ValueError(stage+' receipt count mismatch')
    out = {}
    for (key,messages,_,budget), r in zip(jobs,rows):
        prompt = tokenizer.apply_chat_template(messages,tokenize=False,add_generation_prompt=True)
        tokens = tokenizer.encode(prompt,add_special_tokens=False)
        fits = len(tokens)+budget <= context
        if (key != (r['id'],r['view']) or sha256(prompt.encode()).hexdigest() != r['prompt_sha256']
                or len(tokens) != r['input_tokens'] or fits != r['called']):
            raise ValueError(stage+' receipt does not match the reconstructed input')
        out[key] = r
    return out


def local_backend(args, source_proto, ranked_proto):
    from transformers import AutoTokenizer
    model_path = args.model.resolve(strict=True)
    weights_manifest = model_path/'verified-manifest.json'
    revision = read(weights_manifest).get('revision') if weights_manifest.exists() else None
    if any(p.get('revision') and p['revision'] != revision for p in (source_proto,ranked_proto)):
        raise ValueError('Model revisions differ between the audit and original reviews')
    config = json.loads((model_path/'config.json').read_bytes())
    settings = ranked_proto.get('engine') or dict(
        dtype='auto', seed=42, max_model_len=config['max_position_embeddings'], max_num_seqs=16,
        max_num_batched_tokens=4096, gpu_memory_utilization=0.9, enforce_eager=True,
        enable_prefix_caching=True, generation_config='vllm')
    context = settings['max_model_len']
    if not 0 < args.max_output_tokens < context <= config['max_position_embeddings']:
        raise ValueError('Output and context limits must fit the selected model')
    tokenizer = AutoTokenizer.from_pretrained(model_path,local_files_only=True)
    identity = dict(model=str(model_path), revision=revision, engine=settings, temperature=0,
                    versions={p:version(p) for p in ('torch','vllm','transformers')})
    engine = None

    def infer(jobs, directory, phase):
        nonlocal engine
        if args.verify_run:
            return replay(jobs, tokenizer, directory, phase, context)
        if jobs and engine is None:
            from vllm import LLM
            engine = LLM(model=str(model_path), **settings)
        return generate(jobs, engine, tokenizer, context, directory, phase)

    return identity, Path(sys.modules[generate.__module__].__file__), infer


def remote_backend(args, source_proto, ranked_proto):
    from contract_evidence.runtime import opencode_go as go

    model = args.opencode_go
    effort = args.reasoning_effort or 'low'
    if not model.strip() or args.max_output_tokens <= 0:
        raise ValueError('OpenCode Go needs a model and positive output limit')
    upstream = {stage:{k:protocol.get(k) for k in ('model','revision')}
                for stage,protocol in (('source',source_proto),('ranked',ranked_proto)) if protocol}
    identity = dict(backend='opencode-go', model=model, revision=None, upstream_models=upstream,
                    engine=dict(endpoint=go.API_URL, reasoning_effort=effort, structured_output='json_schema',
                                store=False))
    client = None
    response_ids = set()

    def infer(jobs, directory, phase):
        nonlocal client
        paths = [directory/f'{phase}-{n:05d}.json' for n in range(len(jobs))]
        if args.verify_run and set(paths) != set(directory.glob(phase+'-[0-9]*.json')):
            raise ValueError(phase+' receipt inventory does not match the reconstructed jobs')
        receipts = {}
        for path, (key, messages, schema, limit) in zip(paths, jobs):
            fingerprint = go.request_fingerprint(model, messages, schema, limit, reasoning_effort=effort)
            task = dict(id=key[0], view=key[1], called=True, prompt_sha256=fingerprint)
            try:
                if args.verify_run:
                    batch = read(path)
                    if not isinstance(batch, list) or len(batch) != 1 or not isinstance(batch[0], dict):
                        raise ValueError('Invalid archived OpenCode Go receipt')
                    receipt = batch[0]
                else:
                    if client is None:
                        client = go.OpenCodeGo(model=model, key_path=args.opencode_key_file,
                                               reasoning_effort=effort)
                    conversation = json.dumps([phase,*key], ensure_ascii=True, separators=(',',':'))
                    reply = client.complete(messages, schema, limit, conversation=conversation)
                    receipt = {**task, **reply}
                parsed = go.parse_response(receipt.get('response'), model, limit)
                if receipt != {**task, **parsed} or parsed['response_id'] in response_ids:
                    raise ValueError('OpenCode Go receipt metadata or request identity differs')
                response_ids.add(parsed['response_id'])
            except (OSError, ValueError) as exc:
                if not args.verify_run:
                    atomic_json(directory/'failed-request.json', dict(phase=phase, id=key[0], view=key[1],
                                prompt_sha256=fingerprint, error_type=type(exc).__name__, usage_verified=False))
                raise
            if not args.verify_run:
                atomic_json(path, [receipt])
            receipts[key] = receipt
        return receipts

    return identity, Path(go.__file__), infer


# A published local run predates the explicit backend selector. Only the known
# runner revision is interchangeable for its unchanged local execution path.
LEGACY_LOCAL_RUNNER = 'b7c9fc75674ae5668bf24468c568e5bed2ccc82d0c5d00fabc97d3c02e0798af'


def run(args):
    from contract_evidence.evidence.model import cluster_audit as audit
    materials,ledgers,finals,plans,hashes,source_proto,ranked_proto = load_inputs(args)
    directory = args.verify_run or args.output
    remote = getattr(args, 'opencode_go', None) is not None
    backend = remote_backend if remote else local_backend
    identity, implementation, infer = backend(args, source_proto, ranked_proto)
    manifest = dict(**hashes, **identity, schema='cluster-contract-audit-v1',
                    mode='audit_existing_report' if args.source_review else 'candidate_only',
                    max_tokens=args.max_output_tokens,contracts=len(plans),pairs=sum(len(p) for p in plans.values()),
                    code_sha256={p.name:digest(p) for p in (Path(__file__), Path(audit.__file__), implementation)})
    if args.verify_run:
        archived = read(directory/'protocol.json')
        runner = Path(__file__).name
        if not remote and archived.get('code_sha256',{}).get(runner) == LEGACY_LOCAL_RUNNER:
            manifest['code_sha256'][runner] = LEGACY_LOCAL_RUNNER
        if archived != manifest or read(directory/'plan.json') != plans:
            raise ValueError('Archived protocol or task ledger differs')
        if remote and (directory/'failed-request.json').exists():
            raise ValueError('The archived OpenCode Go run stopped with an unverified request')
    else:
        directory.mkdir(parents=True,exist_ok=False)
        atomic_json(directory/'protocol.json',manifest)
        atomic_json(directory/'plan.json',plans)
    attempts = []
    decisions = {cid:{} for cid in plans}
    for phase in ('initial','reanchor'):
        jobs, tasks = [], {}
        for cid, plan in plans.items():
            for family, record in plan.items():
                selected = record['initial'] if phase=='initial' else audit.fallback_tasks(record,decisions[cid])
                for task in selected:
                    key = cid,task['id']
                    if key in tasks or task['id'] in decisions[cid] or task['family'] != family:
                        raise ValueError('Ambiguous task identity')
                    messages, schema = audit.audit_request(materials[cid],ledgers[cid],task)
                    jobs.append((key,messages,schema,args.max_output_tokens))
                    tasks[key] = task
        receipts = infer(jobs, directory, phase)
        for (cid,tid), task in tasks.items():
            receipt = receipts[cid,tid]
            error = receipt['error']
            if not receipt['called'] or receipt.get('finish_reason') != 'stop':
                error = error or 'incomplete_response'
            if error is None:
                try:
                    verdict = audit.parse_audit(receipt['raw'],materials[cid],ledgers[cid],task)
                except ValueError as exc:
                    error = str(exc)
            if error is not None:
                verdict = audit.failed_audit(error)
            decisions[cid][tid] = verdict
            attempts.append(dict(id=cid,task_id=tid,family=task['family'],group_id=task['group_id'],
                                 phase=phase,task=task,assessment=verdict,called=receipt['called'],
                                 error=error,prompt_sha256=receipt['prompt_sha256']))
    reports = []
    for cid, plan in plans.items():
        report = audit.finalize(plan,decisions[cid])
        if report['before'] != sorted(finals[cid]['retained']):
            raise ValueError('Audit baseline changed during verification')
        reports.append(dict(id=cid,**report))
    if remote:
        checksums = {path.name:digest(path) for stage in ('initial','reanchor')
                     for path in directory.glob(stage+'-[0-9]*.json')}
        receipt_manifest = directory/'receipt-sha256.json'
        if args.verify_run:
            if checksums != read(receipt_manifest):
                raise ValueError('Archived OpenCode Go receipt checksums differ')
        else:
            atomic_json(receipt_manifest, checksums)
    for name,rows in [('attempts.json',attempts),('reports.json',reports)]:
        if args.verify_run:
            if rows != read(directory/name):
                raise ValueError('Reconstructed '+name+' differs')
        else:
            atomic_json(directory/name,rows)
    print(f'{len(reports)} contracts, {len(attempts)} audit decisions, {sum(a["called"] for a in attempts)} actual calls')


def parse_args(argv=None):
    from contract_evidence.runtime.opencode_go import DEFAULT_MODEL
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',type=Path,required=True)
    parser.add_argument('--ledgers',type=Path,help='Separate Stage 1 ledger export for an archived judgment input')
    parser.add_argument('--source-review',type=Path)
    parser.add_argument('--ranked-review',type=Path)
    backend = parser.add_mutually_exclusive_group(required=True)
    backend.add_argument('--model', type=Path, help='Local Hugging Face model directory')
    backend.add_argument('--opencode-go', nargs='?', const=DEFAULT_MODEL, metavar='MODEL',
                         help=f'Use the OpenCode Go Responses API (default model {DEFAULT_MODEL})')
    parser.add_argument('--opencode-key-file', type=Path, help='OpenCode Go credential file for live requests')
    parser.add_argument('--reasoning-effort', choices=('none','minimal','low','medium','high','xhigh'),
                        help='OpenCode Go reasoning effort (default low)')
    parser.add_argument('--max-output-tokens',type=int,default=384)
    output = parser.add_mutually_exclusive_group(required=True)
    output.add_argument('--output',type=Path)
    output.add_argument('--verify-run',type=Path,help='Rebuild prompts, parse stored responses and verify reports offline')
    args = parser.parse_args(argv)
    if args.opencode_go is None and (args.opencode_key_file is not None or args.reasoning_effort is not None):
        parser.error('--opencode-key-file and --reasoning-effort require --opencode-go')
    return args


if __name__ == '__main__':
    run(parse_args())
