#!/usr/bin/env python3
"""Run the local model on the judgment_material exported by 'inspect --judgment-cards'."""
import argparse
from hashlib import sha256
from importlib.metadata import version
import json
import math
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from contract_evidence.evidence.model import family_report as review


def save(path, data):
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False)+'\n')
    tmp.replace(path)


def run(args):
    from transformers import AutoTokenizer
    from vllm import LLM, SamplingParams
    from vllm.sampling_params import StructuredOutputsParams
    model_path = args.model.resolve(strict=True)
    tokenizer = AutoTokenizer.from_pretrained(model_path,local_files_only=True)
    wire = args.input.read_bytes()
    rows = json.loads(wire)
    if not isinstance(rows, list) or len({r['id'] for r in rows})!=len(rows):
        raise ValueError('Expected distinct inspect records')
    jobs = []
    targets = []
    seen = {}
    for row in rows:
        material = row['judgment_material']
        families=list(material['cards'])
        variants=[('scoped_contract',families,True)]
        if args.with_controls:
            variants.append(('unscoped_contract',families,False))
            variants.extend(('scoped_single',[f],True) for f in families)
        for arm,selected,scoped in variants:
            if not selected:
                targets.append(dict(id=row['id'],arm=arm,families=[],request=None))
                continue
            messages,ordered=review.report_messages(material,selected,scoped=scoped)
            prompt=tokenizer.apply_chat_template(messages,tokenize=False,add_generation_prompt=True)
            h=sha256(prompt.encode()).hexdigest()
            if h not in seen:
                tokens=tokenizer.encode(prompt,add_special_tokens=False)
                seen[h]=len(jobs)
                jobs.append((dict(prompt_sha256=h,families=ordered,input_tokens=len(tokens)),tokens))
            targets.append(dict(id=row['id'],arm=arm,families=ordered,request=seen[h]))
    # The caller-supplied vocabulary determines the longest admissible output.
    list_lengths=(len(tokenizer.encode(json.dumps({'retained':meta['families']}),add_special_tokens=False))
                  for meta,_ in jobs)
    limit=max(192,2*max(list_lengths,default=0)+32)
    config=json.loads((model_path/'config.json').read_bytes())
    maximum=args.context_limit or config['max_position_embeddings']
    if not limit<maximum<=config['max_position_embeddings']:
        raise ValueError('Context limit must fit the model and allow a reply')
    eligible=[len(t)+limit for _,t in jobs if len(t)+limit<=maximum]
    capacity=min(maximum,1024*math.ceil(max(eligible,default=limit)/1024))
    engine=dict(dtype='auto',seed=42,max_model_len=capacity,max_num_seqs=16,max_num_batched_tokens=4096,
                gpu_memory_utilization=0.90,enforce_eager=True,enable_prefix_caching=True,generation_config='vllm')
    manifest=model_path/'verified-manifest.json'
    identity=json.loads(manifest.read_bytes()) if manifest.exists() else {}
    protocol=dict(model=str(model_path),revision=identity.get('revision'),versions={p:version(p) for p in ('torch','vllm','transformers')},
                  input_sha256=sha256(wire).hexdigest(),review_sha256=sha256(Path(review.__file__).read_bytes()).hexdigest(),
                  runner_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),schema='supplied family subset',
                  system=review.INSTRUCTION,contracts=len(rows),with_controls=args.with_controls,
                  distinct_prompts=len(jobs),pairs=sum(len(r['judgment_material']['cards']) for r in rows),
                  temperature=0,max_tokens=limit,engine=engine,context_limit=maximum)
    # Each run owns its directory, including any partial output after interruption.
    args.output.mkdir(parents=True,exist_ok=False)
    save(args.output/'protocol.json',protocol)
    save(args.output/'targets.json',targets)
    model=LLM(model=str(model_path),**engine) if eligible else None
    for start in range(0,len(jobs),24):
        batch=jobs[start:start+24]
        fits=[j for j in batch if len(j[1])+limit<=maximum]
        params=[SamplingParams(temperature=0,seed=42,max_tokens=limit,
                               structured_outputs=StructuredOutputsParams(json=review.report_schema(meta['families'])))
                for meta,_ in fits]
        outputs=model.generate([dict(prompt_token_ids=t) for _,t in fits],sampling_params=params,use_tqdm=False) if fits else []
        if len(outputs)!=len(fits):
            raise RuntimeError('Inference output count mismatch')
        replies=iter(outputs)
        saved=[]
        for offset,(metadata,tokens) in enumerate(batch):
            metadata=dict(**metadata,request=start+offset)
            if len(tokens)+limit>maximum:
                saved.append(dict(**metadata,called=False,retained=[],unconfirmed=metadata['families'],error='context_capacity'))
                continue
            response=next(replies)
            if not response.finished or list(response.prompt_token_ids)!=tokens or len(response.outputs)!=1:
                raise RuntimeError('Inference response does not match its request')
            answer=response.outputs[0]
            try:
                if answer.finish_reason!='stop':
                    raise ValueError('incomplete_response')
                result=dict(**review.parse_report(answer.text,metadata['families']),error=None)
            except ValueError as exc:
                result=dict(retained=[],unconfirmed=metadata['families'],error=str(exc))
            saved.append(dict(**metadata,called=True,raw=answer.text,output_tokens=len(answer.token_ids),
                              finish_reason=answer.finish_reason,**result))
        save(args.output/f'batch-{start:05}.json',saved)
        print(f'Processed {start+len(batch)} of {len(jobs)}',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',type=Path,required=True)
    parser.add_argument('--model',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--context-limit',type=int)
    parser.add_argument('--with-controls',action='store_true',
                        help='Also review without scope relationships and review each supplied family individually')
    run(parser.parse_args())
