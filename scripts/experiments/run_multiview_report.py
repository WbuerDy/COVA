#!/usr/bin/env python3
"""Fresh, reproducible direct and source opinions with distinct-analyzer voting."""
import argparse
import fcntl
from hashlib import sha256
from importlib.metadata import version
import json
import math
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from contract_evidence.evidence.model import factual_review, family_report, multiview_report, ranked_review
from contract_evidence.learning.small_model_training import atomic_json
from scripts.experiments.confirm_ranked_candidates import by_id, read


def digest(path):
    hasher=sha256()
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(4*1024*1024),b''):
            hasher.update(block)
    return hasher.hexdigest()


def token_hash(ids):
    return sha256(json.dumps(list(ids),separators=(',',':')).encode()).hexdigest()


def store(path,content,check=False):
    if path.exists() or check:
        if read(path)!=content:
            raise ValueError('Artifact differs from replay at '+str(path))
    else:
        atomic_json(path,content)


def requests(stage,mats,records,tokenizer):
    for cid,m in mats.items():
        if not m['cards']:
            continue
        if stage=='source':
            messages=factual_review.lead_messages(m)
            schema=factual_review.lead_schema(family_report.family_order(m))
            budget=768
        else:
            messages,ordered=ranked_review.ranked_messages(m,records[cid])
            # The original direct prompt uses neutral family names, including for novel subtypes.
            body=json.loads(messages[1]['content'])
            for item in body['candidate_families']:
                f=item['id']
                item['title']={'SWC-110':'assertion violation','SWC-123':'requirement violation'}.get(f,f.replace('_',' '))
            messages[1]['content']=json.dumps(body,sort_keys=True,ensure_ascii=False,separators=(',',':'))
            schema=family_report.report_schema(ordered)
            budget=192
        prompt=tokenizer.apply_chat_template(messages,tokenize=False,add_generation_prompt=True)
        tokens=tokenizer.encode(prompt,add_special_tokens=False)
        yield dict(id=cid,stage=stage,tokens=tokens,schema=schema,budget=budget,
                   prompt_sha256=sha256(prompt.encode()).hexdigest(),input_token_sha256=token_hash(tokens))


def inference(stage,jobs,engine_args,model,out,verify):
    engine=None
    batch_size=16 if stage=='direct' else 24
    receipts={}
    for start in range(0,len(jobs),batch_size):
        batch=jobs[start:start+batch_size]
        path=out/f'{stage}-{start:05}.json'
        if verify or path.exists():
            rows=read(path)
        else:
            if engine is None:
                from vllm import LLM, SamplingParams
                from vllm.sampling_params import StructuredOutputsParams
                engine=LLM(model=str(model),**engine_args)
            rows=[]
            sampling=[SamplingParams(temperature=0,seed=42,max_tokens=j['budget'],
                      structured_outputs=StructuredOutputsParams(json=j['schema'])) for j in batch]
            replies=engine.generate([dict(prompt_token_ids=j['tokens']) for j in batch],
                                    sampling_params=sampling,use_tqdm=False)
            if len(replies)!=len(batch):
                raise ValueError('Incomplete generation batch')
            for job,reply in zip(batch,replies):
                if not reply.finished or list(reply.prompt_token_ids)!=job['tokens'] or len(reply.outputs)!=1:
                    raise ValueError('Engine response token identity mismatch')
                a=reply.outputs[0]
                rows.append(dict(id=job['id'],stage=stage,called=True,prompt_sha256=job['prompt_sha256'],
                                 input_token_sha256=job['input_token_sha256'],input_tokens=len(job['tokens']),
                                 raw=a.text,finish_reason=a.finish_reason,output_token_ids=list(a.token_ids),
                                 output_token_sha256=token_hash(a.token_ids)))
            store(path,rows)
        if len(rows)!=len(batch):
            raise ValueError('Wrong receipt batch size')
        for r,job in zip(rows,batch):
            if (r['id']!=job['id'] or r['stage']!=stage or not r['called']
                    or r['input_token_sha256']!=job['input_token_sha256'] or r['prompt_sha256']!=job['prompt_sha256']
                    or r['input_tokens']!=len(job['tokens']) or r['output_token_sha256']!=token_hash(r['output_token_ids'])):
                raise ValueError('Invalid inference receipt')
            receipts[r['id']]=r
        print(stage,start+len(batch),'/',len(jobs),flush=True)
    if set(out.glob(stage+'-[0-9]*.json'))!={out/f'{stage}-{s:05}.json' for s in range(0,len(jobs),batch_size)}:
        raise ValueError('Extra or missing receipt files')
    return receipts


def main(args):
    if args.mode=='run':
        for mode in ('direct','source','verify'):
            argv=list(sys.argv[1:])
            argv[argv.index('--mode')+1]=mode
            subprocess.run([sys.executable,str(Path(__file__).resolve()),*argv],check=True)
        return
    from transformers import AutoTokenizer
    rows=by_id(read(args.input))
    mats={i:r['judgment_material'] for i,r in rows.items()}
    records=by_id(read(args.sources))
    if records.keys()!=mats.keys():
        raise ValueError('Inputs and complete original sources do not match')
    cluster={}
    cluster_hash=None
    if args.cluster_run:
        if read(args.cluster_run/'protocol.json')['input_sha256']!=digest(args.input):
            raise ValueError('Cluster audit is for a different source/candidate input')
        cluster_hash=digest(args.cluster_run/'reports.json')
        cluster=by_id(read(args.cluster_run/'reports.json'))
        if cluster.keys()!=mats.keys():
            raise ValueError('Cluster report roster differs')
    model=args.model.resolve(strict=True)
    manifest=read(model/'verified-manifest.json')
    for name,meta in manifest['files'].items():
        weight=model/name
        if weight.stat().st_size!=meta['bytes'] or (args.check_weights and digest(weight)!=meta['sha256']):
            raise ValueError('Model weight mismatch: '+name)
    tokenizer=AutoTokenizer.from_pretrained(model,local_files_only=True)
    args.output.mkdir(parents=True,exist_ok=True)
    jobs={stage:list(requests(stage,mats,records,tokenizer)) for stage in ('direct','source')}
    limit=read(model/'config.json')['max_position_embeddings']
    protocols={}
    for stage,work in jobs.items():
        capacity=max((len(j['tokens'])+j['budget'] for j in work),default=1)
        context=math.ceil(capacity/1024)*1024 if stage=='direct' else min(32768,limit)
        if capacity>context or context>limit:
            raise ValueError('Required model context outside capacity')
        protocols[stage]=dict(dtype='bfloat16' if stage=='direct' else 'auto',max_model_len=context,
                              max_num_seqs=16,max_num_batched_tokens=4096,gpu_memory_utilization=0.90,
                              enforce_eager=True,enable_prefix_caching=stage!='direct',seed=42,generation_config='vllm')
    config=dict(schema='multiview-source-direct-distinct-tools-v1',contracts=len(rows),
                pairs=sum(len(m['cards']) for m in mats.values()),model=manifest['repository'],revision=manifest['revision'],
                engine=protocols,input_sha256=digest(args.input),source_sha256=digest(args.sources),
                cluster_reports_sha256=cluster_hash,model_manifest_sha256=digest(model/'verified-manifest.json'),
                tokenizer_sha256=digest(model/'tokenizer.json'),temperature=0,policy='2 of 3 views or disputed model union',
                versions={p:version(p) for p in ('torch','transformers','vllm')},
                code_sha256={p.name:digest(p) for p in [Path(__file__),*(Path(m.__file__) for m in (
                    multiview_report,factual_review,family_report,ranked_review))]})
    check=args.mode=='verify'
    store(args.output/'protocol.json',config,check)
    index=[{k:v for k,v in j.items() if k not in ('tokens','schema')}|
           dict(input_tokens=len(j['tokens'])) for work in jobs.values() for j in work]
    store(args.output/'input-index.json',index,check)
    if args.mode=='prepare':
        print('Prepared',len(index),'fresh inference inputs',flush=True)
        return
    stages=('direct','source') if check else (args.mode,)
    with (args.output/'.run.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_SH if check else fcntl.LOCK_EX)
        receipts={stage:inference(stage,jobs[stage],protocols[stage],model,args.output,check) for stage in stages}
    if not check:
        return
    reports=[]
    for cid,m in mats.items():
        errors={}
        values={'direct':[], 'source':None}
        if m['cards']:
            for stage in stages:
                r=receipts[stage][cid]
                try:
                    if r['finish_reason']!='stop':
                        raise ValueError('Incomplete model response')
                    # A receipt contains the raw output and the exact IDs returned by the engine.
                    raw=tokenizer.decode(r['output_token_ids'],skip_special_tokens=True)
                    if raw!=r['raw']:
                        raise RuntimeError('Decoded output tokens differ from archived model text')
                    values[stage]=(family_report.parse_report(raw,m['cards'])['retained'] if stage=='direct' else
                                   multiview_report.source_diagnosis(raw,m))
                except ValueError as exc:
                    errors[stage]=str(exc)
        reports.append(dict(id=cid,snapshots=[u['snapshot'] for u in m['sources']],errors=errors,
                            **multiview_report.fuse_report(
            m,values['direct'],values['source'],cluster.get(cid))))
    store(args.output/'reports.json',reports)
    print('Replayed',len(index),'calls for',len(reports),'contracts; parse errors',sum(len(r['errors']) for r in reports))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',type=Path,required=True)
    parser.add_argument('--sources',type=Path,required=True)
    parser.add_argument('--model',type=Path,required=True)
    parser.add_argument('--cluster-run',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--check-weights',action='store_true',help='Verify all model weight files by SHA-256')
    parser.add_argument('--mode',choices=('prepare','run','direct','source','verify'),required=True)
    main(parser.parse_args())
