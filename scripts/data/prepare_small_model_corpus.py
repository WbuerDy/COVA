#!/usr/bin/env python3
"""Assemble source-backed SFT and reviewed FORGE candidates with shared exclusion/splits."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from scripts import script_sources
from contract_evidence.common.paths import PROJECT_ROOT, package_sources
from contract_evidence.data.small_model_data import local_tokenizer_identity
from contract_evidence.data.small_model_public_sft import assemble_corpus, forge_entries, public_sft_entries


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sft',type=Path,default=Path('datasets/external/Smart-LLaMA-DPO'))
    parser.add_argument('--forge',type=Path,default=Path('datasets/small-model-forge-v2'))
    parser.add_argument('--curated',type=Path,default=Path('datasets/external/FORGE-Curated'))
    parser.add_argument('--original',type=Path,default=Path('datasets/external/FORGE-Artifacts'))
    parser.add_argument('--output',type=Path,default=Path('datasets/small-model-public-500-v1'))
    parser.add_argument('--preserve-holdouts-from',type=Path)
    parser.add_argument('--exclude',type=Path,action='append')
    parser.add_argument('--tokenizer',type=Path,required=True)
    parser.add_argument('--tokenizer-revision',required=True)
    parser.add_argument('--max-tokens',type=int,default=4096)
    parser.add_argument('--train-cap',type=int,default=500)
    args=parser.parse_args()
    from transformers import AutoTokenizer
    tokenizer=AutoTokenizer.from_pretrained(str(args.tokenizer),local_files_only=True)
    identity=local_tokenizer_identity(tokenizer,args.tokenizer,args.tokenizer_revision)
    entries,ledger=public_sft_entries(args.sft)
    print(json.dumps({'stage':'extracted','anchored_annotations':sum(bool(e['anchors']) for e in entries)}),flush=True)
    graph_paths=list((args.curated/'flatten/vfp-vuln').glob('*.json'))+list((args.original/'derived-pairs-v2').glob('*.json'))
    metadata=list((args.curated/'dataset-curated/findings').rglob('*.json'))+list((args.original/'dataset/results').rglob('*.json'))
    entries.extend(forge_entries(args.forge,graph_paths,metadata))
    prior_holdouts={}
    if args.preserve_holdouts_from:
        prior_assignments={r['group_id']:r['assigned_split'] for r in (json.loads(line) for line in (args.preserve_holdouts_from/'selection.jsonl').read_text().splitlines())}
        for row in (json.loads(line) for line in (args.preserve_holdouts_from/'source-groups.jsonl').read_text().splitlines()):
            split=prior_assignments.get(row['group_id'])
            if split in ('validation','test'):prior_holdouts[row['normalized_source_sha256']]=split
    manifest=assemble_corpus(entries,ledger,args.exclude or [Path('datasets/prepared-full-20261030'),Path('datasets/development143')],
        args.output,tokenizer,identity,args.max_tokens,args.train_cap,prior_holdouts)
    input_paths=[args.sft/'acquisition.json',args.forge/'manifest.json',*graph_paths,*metadata]
    if args.preserve_holdouts_from:
        input_paths.extend(args.preserve_holdouts_from/name for name in ('manifest.json','selection.jsonl','source-groups.jsonl'))
        manifest['prior_holdout_corpus']=str(args.preserve_holdouts_from)
    manifest['inputs']={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(set(input_paths))}
    manifest['revisions']={name:json.loads((directory/'acquisition.json').read_text())['revision'] for name,directory in [('Smart-LLaMA-DPO',args.sft),('FORGE-Curated',args.curated),('FORGE-Artifacts',args.original)]}
    manifest['implementation']={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in [*package_sources(), *script_sources(), Path(__file__),PROJECT_ROOT / 'contract_evidence/data/small_model_public_sft.py',PROJECT_ROOT / 'contract_evidence/data/small_model_data.py',PROJECT_ROOT / 'contract_evidence/learning/small_model_schema.py']}
    (args.output/'manifest.json').write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
    print(json.dumps({k:manifest[k] for k in ('counts','group_counts','category_counts','eligible_training_before_cap','rejections')},indent=2,sort_keys=True))


if __name__=='__main__':main()
