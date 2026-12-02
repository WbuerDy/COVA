#!/usr/bin/env python3
"""Classify source-backed findings, then independently verify any additional leading candidate."""
import argparse
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from contract_evidence.evidence.model import factual_review as review
from contract_evidence.evidence.model import family_report
from contract_evidence.learning.small_model_training import atomic_json


def generate(jobs, model, tokenizer, context_limit, out_dir, stage):
    from vllm import SamplingParams
    from vllm.sampling_params import StructuredOutputsParams

    results = {}
    for start in range(0, len(jobs), 24):
        batch = jobs[start:start+24]
        entries = []
        inputs = []
        params = []
        for key, messages, schema, budget in batch:
            prompt = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
            tokens = tokenizer.encode(prompt, add_special_tokens=False)
            entry = dict(id=key[0], view=key[1], prompt_sha256=sha256(prompt.encode()).hexdigest(),
                         input_tokens=len(tokens), called=False, error=None)
            entries.append(entry)
            if len(tokens) + budget > context_limit:
                entry['error'] = 'context_capacity'
                continue
            inputs.append(dict(prompt_token_ids=tokens))
            params.append(SamplingParams(temperature=0, seed=42, max_tokens=budget,
                          structured_outputs=StructuredOutputsParams(json=schema)))
        responses = model.generate(inputs, sampling_params=params, use_tqdm=False) if inputs else []
        if len(responses) != len(inputs):
            raise RuntimeError('Model response count mismatch')
        replies = iter(zip(inputs, responses))
        for entry, (key, _, _, _) in zip(entries, batch):
            if entry['error'] is None:
                sent, reply = next(replies)
                if (not reply.finished or sent['prompt_token_ids'] != list(reply.prompt_token_ids)
                        or len(reply.outputs) != 1):
                    raise RuntimeError('Model response does not match its input')
                answer = reply.outputs[0]
                entry.update(called=True, raw=answer.text, output_tokens=len(answer.token_ids),
                             finish_reason=answer.finish_reason,
                             error=None if answer.finish_reason == 'stop' else 'incomplete_response')
            results[key] = entry
        atomic_json(out_dir/f'{stage}-{start:05}.json', entries)
        print(f'{stage} {start + len(batch)}/{len(jobs)}', flush=True)
    return results


def run(args):
    from transformers import AutoTokenizer
    from vllm import LLM

    wire = args.input.read_bytes()
    rows = json.loads(wire)
    if not isinstance(rows, list) or len({r['id'] for r in rows}) != len(rows):
        raise ValueError('Expected distinct inspect records')
    path = args.model.resolve(strict=True)
    tokenizer = AutoTokenizer.from_pretrained(path, local_files_only=True)
    configured = json.loads((path/'config.json').read_bytes())['max_position_embeddings']
    limit = args.context_limit or configured
    if not 0 < args.fact_tokens < limit <= configured:
        raise ValueError('Context limit must fit the model and allow a fact response')
    sources = {r['id']: r['judgment_material'] for r in rows}
    active = {cid: m for cid, m in sources.items() if m['cards']}
    valid_lines = {cid: {int(n) for source in m['sources'] for n in source['lines']}
                   for cid, m in active.items()}
    args.output.mkdir(parents=True, exist_ok=False)
    settings = dict(dtype='auto', seed=42, max_model_len=limit, max_num_seqs=16, max_num_batched_tokens=4096,
                    gpu_memory_utilization=0.90, enforce_eager=True, enable_prefix_caching=True,
                    generation_config='vllm')
    manifest = path/'verified-manifest.json'
    identity = json.loads(manifest.read_bytes()) if manifest.exists() else {}
    protocol = dict(model=str(path), revision=identity.get('revision'), engine=settings, temperature=0,
                    schema='source findings and independently confirmed leading diagnosis',
                    lead_system=review.RANK_INSTRUCTION, confirm_system=review.CONFIRM_INSTRUCTION,
                    fact_system=review.FACT_INSTRUCTION, map_system=review.MAP_INSTRUCTION,
                    fact_tokens=args.fact_tokens, input_sha256=sha256(wire).hexdigest(), records=len(rows),
                    pairs=sum(len(m['cards']) for m in sources.values()),
                    code_sha256={p.name: sha256(p.read_bytes()).hexdigest() for p in
                                 (Path(__file__),Path(review.__file__),Path(family_report.__file__))},
                    versions={p: version(p) for p in ('torch','vllm','transformers')})
    atomic_json(args.output/'protocol.json', protocol)
    audit_jobs = [((cid, 'source'), review.fact_messages(m, guided=False), review.FACT_SCHEMA, args.fact_tokens)
                  for cid, m in active.items()]
    model = LLM(model=str(path), **settings) if audit_jobs else None

    def infer(jobs, stage):
        return generate(jobs, model, tokenizer, limit, args.output, stage)

    reports = {cid: dict(id=cid, facts=[], invalid_facts=0, mapping={}, source_families=[],
                         lead=None, lead_confirmed=False, errors={}) for cid in sources}

    def parsed(entry, stage, parse, *args):
        errors = reports[entry['id']]['errors']
        if entry['error']:
            errors[stage] = entry['error']
            return None
        try:
            return parse(entry['raw'], *args)
        except ValueError as exc:
            errors[stage] = str(exc)
            return None

    for (cid, _), entry in infer(audit_jobs, 'audit').items():
        facts = parsed(entry, 'audit', review.parse_facts, valid_lines[cid])
        if facts:
            reports[cid].update(facts)

    mapping_jobs = []
    for cid, material in active.items():
        facts = reports[cid]['facts']
        if facts:
            families = family_report.family_order(material)
            longest = max(len(tokenizer.encode(json.dumps(f), add_special_tokens=False)) for f in families)
            budget = 32 + len(facts) * (longest + 20)
            mapping_jobs.append(((cid, 'source'), review.mapping_messages(material, facts),
                                 review.map_schema(len(facts), families), budget))
    for (cid, _), entry in infer(mapping_jobs, 'classify').items():
        report = reports[cid]
        mapping = parsed(entry, 'classify', review.parse_mapping, len(report['facts']), active[cid]['cards'])
        if mapping:
            report.update(mapping=mapping['mapping'], source_families=mapping['retained'])

    rank_jobs = [((cid, 'rank'), review.lead_messages(m), review.lead_schema(family_report.family_order(m)),
                  args.fact_tokens) for cid, m in active.items()]
    confirmation_jobs = []
    for (cid, _), entry in infer(rank_jobs, 'rank').items():
        material = active[cid]
        lead = parsed(entry, 'rank', review.parse_lead, material['cards'], valid_lines[cid])
        reports[cid]['lead'] = lead
        if lead is not None and lead not in reports[cid]['source_families']:
            confirmation_jobs.append(((cid, lead), review.confirmation_messages(material, lead),
                                      review.CONFIRM_SCHEMA, args.fact_tokens))
    for (cid, _), entry in infer(confirmation_jobs, 'confirm').items():
        confirmed = parsed(entry, 'confirm', review.parse_confirmation, valid_lines[cid])
        reports[cid]['lead_confirmed'] = confirmed is True

    for cid, report in reports.items():
        kept = review.final_families(report['source_families'], report['lead'], report['lead_confirmed'])
        report.update(retained=kept, unconfirmed=sorted(set(sources[cid]['cards']) - set(kept)))
    atomic_json(args.output/'reports.json', list(reports.values()))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--model', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--context-limit', type=int)
    parser.add_argument('--fact-tokens', type=int, default=768)
    run(parser.parse_args())
