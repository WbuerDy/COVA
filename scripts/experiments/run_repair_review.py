"""Collect or independently replay a source-only repair review on frozen candidate materials."""
import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from contract_evidence.evidence.model import repair_review
from contract_evidence.learning.small_model_training import atomic_json
from scripts.experiments.run_cluster_audit import digest, read, replay
from scripts.experiments.run_factual_review import generate


def run(args):
    from transformers import AutoTokenizer
    directory = args.output or args.verify_run
    inputs = {}
    for path in args.input:
        for row in read(path):
            if row['id'] in inputs:
                raise ValueError('Duplicate record ID')
            inputs[row['id']] = row['judgment_material']
    model_path = args.model.resolve(strict=True)
    tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True)
    context = read(model_path/'config.json')['max_position_embeddings']
    settings = dict(dtype='auto', seed=42, max_model_len=context, max_num_seqs=16, max_num_batched_tokens=4096,
                    gpu_memory_utilization=0.90, enforce_eager=True, enable_prefix_caching=True, generation_config='vllm')
    jobs = [((i,'repair'), *repair_review.request(m),args.max_tokens) for i,m in inputs.items() if m['cards']]
    protocol = dict(schema='source-repair-review-v1', inputs=[digest(p) for p in args.input],
                    source_code={p.name:digest(p) for p in (Path(__file__),Path(repair_review.__file__),
                                  Path(sys.modules[generate.__module__].__file__))}, engine=settings, model=str(model_path),
                    revision=read(model_path/'verified-manifest.json')['revision'], contracts=len(inputs),budget=args.max_tokens)
    if args.output:
        from vllm import LLM
        directory.mkdir(parents=True, exist_ok=False)
        atomic_json(directory/'protocol.json',protocol)
        if jobs:
            generate(jobs, LLM(model=str(model_path), **settings), tokenizer, context, directory, 'repair')
    elif protocol != read(directory/'protocol.json'):
        raise ValueError('Model, inputs or repair review configuration differ')
    receipts = replay(jobs, tokenizer, directory, 'repair', context)
    reports = []
    for i,material in inputs.items():
        entry = receipts.get((i,'repair'))
        error = entry['error'] if entry else None
        findings = {}
        if entry and entry['called'] and not error:
            try:
                findings = repair_review.parse(entry['raw'],material)
            except ValueError as exc:
                error = str(exc)
        reports.append(dict(id=i, snapshots=[s['snapshot'] for s in material['sources']], error=error,
                            findings=findings, retained=sorted(findings)))
    if args.output:
        atomic_json(directory/'reports.json',reports)
    elif read(directory/'reports.json') != reports:
        raise ValueError('Replayed repair reports differ')
    print(len(reports),'contracts,',sum(bool(r['called']) for r in receipts.values()),'real calls,',
          sum(bool(r['error']) for r in reports),'errors',flush=True)


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',type=Path,nargs='+',required=True)
    parser.add_argument('--model',type=Path,required=True)
    parser.add_argument('--max-tokens',type=int,default=768)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--output',type=Path)
    mode.add_argument('--verify-run',type=Path)
    run(parser.parse_args())
