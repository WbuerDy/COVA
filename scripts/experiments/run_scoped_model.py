"""Run immutable, prompt-addressed offline 14B review jobs or verify their receipts."""
import argparse
from importlib.metadata import version
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from contract_evidence.learning.small_model_training import atomic_json
from scripts.experiments.run_cluster_audit import digest, read, replay
from scripts.experiments.run_factual_review import generate


def run(args):
    from transformers import AutoTokenizer
    directory = args.output or args.verify_run
    path = args.model.resolve(strict=True)
    context = read(path / 'config.json')['max_position_embeddings']
    jobs = [((r['id'], r['view']), r['messages'], r['schema'], r['budget']) for r in read(args.jobs)]
    if len({j[0] for j in jobs}) != len(jobs) or any(not 0 < j[3] < context for j in jobs):
        raise ValueError('Invalid job key or budget')
    settings = dict(dtype='auto', seed=42, max_model_len=context, max_num_seqs=16, max_num_batched_tokens=4096,
                    gpu_memory_utilization=0.90, enforce_eager=True, enable_prefix_caching=True, generation_config='vllm')
    protocol = dict(schema='scoped-review-v1', model=str(path), revision=read(path/'verified-manifest.json')['revision'],
                    jobs_sha256=digest(args.jobs), jobs=len(jobs), engine=settings, temperature=0,
                    versions={n:version(n) for n in ('vllm','transformers','torch')},
                    code={p.name:digest(p) for p in (Path(__file__),Path(sys.modules[generate.__module__].__file__),
                                                      Path(sys.modules[replay.__module__].__file__))})
    if args.output:
        directory.mkdir(parents=True, exist_ok=False)
        atomic_json(directory/'protocol.json', protocol)
    elif read(directory/'protocol.json') != protocol:
        raise ValueError('Changed inference inputs, code, configuration or weights revision')
    tokenizer = AutoTokenizer.from_pretrained(path, local_files_only=True)
    if args.output and jobs:
        from vllm import LLM
        generate(jobs, LLM(model=str(path), **settings), tokenizer, context, directory, 'review')
    entries = replay(jobs, tokenizer, directory, 'review', context)
    receipt = dict(protocol_sha256=digest(directory/'protocol.json'),
                   batches={p.name:digest(p) for p in sorted(directory.glob('review-*.json'))},
                   called=sum(r['called'] for r in entries.values()), errors=sum(bool(r['error']) for r in entries.values()))
    if args.output:
        atomic_json(directory/'complete.json', receipt)
    elif read(directory/'complete.json') != receipt:
        raise ValueError('Changed model receipts')
    print(f"{receipt['called']}/{len(jobs)} real calls, {receipt['errors']} errors", flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--jobs', type=Path, required=True)
    parser.add_argument('--model', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--output', type=Path)
    mode.add_argument('--verify-run', type=Path)
    run(parser.parse_args())
