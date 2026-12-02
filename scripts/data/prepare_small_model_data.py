#!/usr/bin/env python3
"""Build a pinned, positive-only public audit dataset without evaluation leakage."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from contract_evidence.data.small_model_data import local_tokenizer_identity,original_forge_pairs, prepare_dataset


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--curated',type=Path,default=Path('datasets/external/FORGE-Curated'))
    parser.add_argument('--original',type=Path)
    parser.add_argument('--output',type=Path,default=Path('datasets/small-model-forge-v2'))
    parser.add_argument('--exclude',type=Path,action='append')
    parser.add_argument('--tokenizer',type=Path,required=True)
    parser.add_argument('--tokenizer-revision',required=True)
    parser.add_argument('--max-tokens',type=int,default=4096)
    args=parser.parse_args()
    metadata=list((args.curated/'dataset-curated/findings').rglob('*.json'))
    vfps=list((args.curated/'flatten/vfp-vuln').glob('*.json'))
    revisions={'FORGE-Curated':json.loads((args.curated/'acquisition.json').read_text())['revision']}
    adapter_rejections=[]
    if args.original:
        results=list((args.original/'dataset/results').rglob('*.json'))
        pairs,adapter_rejections=original_forge_pairs(results,args.original)
        derived=args.original/'derived-pairs-v2'
        derived.mkdir(exist_ok=True)
        for pair in pairs:
            p=derived/(pair['vfp_id']+'.json');encoded=json.dumps(pair,sort_keys=True)
            if p.exists() and p.read_text()!=encoded:raise ValueError('Refusing to overwrite changed derived pair '+str(p))
            if not p.exists():p.write_text(encoded)
            vfps.append(p)
        metadata.extend(results)
        revisions['FORGE-Artifacts']=json.loads((args.original/'acquisition.json').read_text())['revision']
    from transformers import AutoTokenizer
    tokenizer=AutoTokenizer.from_pretrained(str(args.tokenizer),local_files_only=True)
    identity=local_tokenizer_identity(tokenizer,args.tokenizer,args.tokenizer_revision)
    manifest=prepare_dataset(vfps,metadata,args.exclude or [Path('datasets/prepared-full-20261030'),Path('datasets/development143')],args.output,revisions,args.max_tokens,tokenizer,identity)
    (args.output/'original-adapter-rejections.jsonl').write_text(''.join(json.dumps(r,sort_keys=True)+'\n' for r in adapter_rejections))
    manifest['original_adapter_rejections']=dict(__import__('collections').Counter(r['reason'] for r in adapter_rejections))
    manifest['original_adapter_pairs']=len(vfps)-len(list((args.curated/'flatten/vfp-vuln').glob('*.json')))
    (args.output/'manifest.json').write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
    print(json.dumps(manifest,indent=2,sort_keys=True))


if __name__=='__main__':main()
