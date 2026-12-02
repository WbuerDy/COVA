#!/usr/bin/env python3
"""Staged candidate-only native/base3B/fresh-SFT3B experiment.

No annotation file is opened until every pool and prediction is sealed. Native
alignment is generated once per cached source input and reused by all arms.
"""
import argparse
import copy
import json
from pathlib import Path
import sys
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from contract_evidence.runtime.neural_anchor_inference import canonical, file_sha256, validate_identity

ARMS=('native','base3b','sft3b')
INPUT_FIELDS=('id','source','filename','snapshot_id','dependencies','evidence','tool_runs','compiler_ast')

def read(path):return json.loads(Path(path).read_text(encoding='utf-8'))
def write(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    if path.exists():raise FileExistsError('Immutable artifact already exists: '+str(path))
    with path.open('x',encoding='utf-8') as stream:stream.write(canonical(value)+'\n')

def inference_input(record):
    return {k:copy.deepcopy(record[k]) for k in INPUT_FIELDS if k in record}

def seal_files(root,name,paths):
    root=Path(root)
    write(root/name,dict(files={str(p):file_sha256(root/p) for p in sorted(paths)},sealed_at=time.time()))

def verify_seal(root,name):
    root=Path(root);seal=read(root/name)
    for path,expected in seal['files'].items():
        if file_sha256(root/path)!=expected:raise ValueError('Sealed artifact changed: '+path)
    return seal

def validate_prediction_inventory(queries,artifact):
    expected={q['id']:q['query_sha256'] for q in queries}
    if len(expected)!=len(queries):raise ValueError('Duplicate frozen queries')
    observed=[]
    for kind in ('predictions','rejected'):
        for row in artifact[kind]:
            qid=row.get('query_id');observed.append(qid)
            if qid not in expected or row.get('query_sha256')!=expected[qid]:raise ValueError('Prediction query/hash mismatch')
            if kind=='predictions':
                if set(row)!={'query_id','query_sha256','model_identity','raw_response'}:raise ValueError('Invalid prediction wire keys')
                validate_identity(row['model_identity'])
    if sorted(observed)!=sorted(expected):raise ValueError('Incomplete or duplicate prediction inventory')

def prepare_native(inputs,output,*,expected_count=143):
    """Only this stage invokes the native candidate generator; no analyzers run."""
    from contract_evidence.collection.candidates import align_candidates
    records=read(inputs)
    if not isinstance(records,list) or len(records)!=expected_count:raise ValueError('Unexpected fixed input count')
    ids=[r['id'] for r in records]
    if len(set(ids))!=len(ids) or any(not isinstance(i,str) or '/' in i or i in {'.','..'} for i in ids):raise ValueError('Invalid or duplicate record IDs')
    root=Path(output);root.mkdir(parents=True,exist_ok=False)
    config=dict(schema='neural-candidate-ablation-v1',ids=ids,input_path=str(Path(inputs).resolve()),input_file_sha256=file_sha256(inputs),
        alignment_options=dict(alignment_k_hop=3,max_ambiguity_sinks=3),query_options=dict(max_nodes=24,max_code_chars=6500),
        arms=list(ARMS),created_at=time.time(),purpose='candidate hypotheses only; no vulnerability verdicts',
        code_hashes=implementation_hashes())
    write(root/'config.json',config)
    for record in records:
        clean=inference_input(record)
        write(root/'inputs'/f'{record["id"]}.json',clean)
        aligned=align_candidates(clean,**config['alignment_options'])
        write(root/'native'/f'{record["id"]}.json',aligned)
        print(canonical(dict(stage='native',id=record['id'],raw_reports=len(clean.get('evidence',[])))),flush=True)
    after=implementation_hashes()
    if after!=config['code_hashes']:raise ValueError('Implementation changed during native generation; partial artifacts retained')
    write(root/'native-generation-manifest.json',dict(implementation_before=config['code_hashes'],implementation_after=after,records=len(ids),completed_at=time.time()))
    seal_files(root,'native-seal.json',['config.json','native-generation-manifest.json']+[f'{folder}/{i}.json' for i in ids for folder in ('inputs','native')])
    return dict(records=len(ids),root=str(root))

def implementation_hashes():
    paths=[ROOT/'contract_evidence/learning/neural_anchor_schema.py',ROOT/'contract_evidence/collection/neural_candidates.py',Path(__file__),ROOT/'contract_evidence/runtime/neural_anchor_inference.py',ROOT/'contract_evidence/evaluations/neural_candidate_validation.py']
    # Native alignment transitively uses source/AST, normalization and graph code.
    # Training/corpus modules are independent and may be working in parallel.
    for folder in ('collection','source','compiler','common','evidence'):
        paths.extend((ROOT/'contract_evidence'/folder).rglob('*.py'))
    paths.extend((ROOT/'contract_evidence').glob('*.py'))
    return {str(p.relative_to(ROOT)):file_sha256(p) for p in sorted(set(paths)) if p.exists()}

def prepare_queries(root):
    from contract_evidence.collection.neural_candidates import build_neural_queries
    root=Path(root);verify_seal(root,'native-seal.json');config=read(root/'config.json');all_queries=[];members={}
    for identifier in config['ids']:
        record=read(root/'inputs'/f'{identifier}.json');native=read(root/'native'/f'{identifier}.json')
        result=build_neural_queries(record,native,**config['query_options'])
        write(root/'queries'/f'{identifier}.json',result)
        for query in result['queries']:
            if query['id'] in members:raise ValueError('Cross-record query ID collision')
            all_queries.append(query);members[query['id']]=identifier
    write(root/'queries.json',all_queries);write(root/'query-membership.json',members)
    seal_files(root,'queries-seal.json',['native-seal.json','queries.json','query-membership.json']+[f'queries/{i}.json' for i in config['ids']])
    return dict(queries=len(all_queries),records=len(config['ids']))

def infer(root,arm,model_path,provenance_path,*,adapter_path=None,adapter_identity_path=None,batch_size=4,max_length=3072):
    from contract_evidence.runtime.neural_anchor_inference import load_local_model,infer_queries
    root=Path(root);verify_seal(root,'native-seal.json');verify_seal(root,'queries-seal.json')
    if arm not in ARMS[1:] or (arm=='sft3b')!=bool(adapter_path):raise ValueError('Arm/adapter mismatch')
    out=root/'predictions'/arm;out.mkdir(parents=True,exist_ok=False)
    run_id=root.name+':'+arm+':'+str(time.time_ns())
    # Durable reservation before opening weights. Failed jobs never overwrite artifacts.
    write(out/'started.json',dict(run_id=run_id,arm=arm,queries_sha256=file_sha256(root/'queries.json'),started_at=time.time()))
    tokenizer,model,identity,binding=load_local_model(model_path,provenance_path,adapter_path=adapter_path,adapter_identity_path=adapter_identity_path,run_id=run_id)
    def event(row):
        with (out/'events.jsonl').open('a') as stream:stream.write(canonical(row)+'\n')
    queries=read(root/'queries.json')
    artifact=infer_queries(queries,tokenizer,model,identity,batch_size=batch_size,max_length=max_length,on_event=event)
    validate_prediction_inventory(queries,artifact);write(out/'artifact.json',artifact)
    write(out/'manifest.json',dict(identity=identity,binding=binding,config=dict(batch_size=batch_size,max_length=max_length,do_sample=False,num_beams=1,seed=42),
        source_input_hashes=read(root/'native-seal.json')['files'],queries_sha256=file_sha256(root/'queries.json'),
        outputs_sha256=file_sha256(out/'artifact.json'),implementation=implementation_hashes(),completed_at=time.time()))
    seal_files(root,f'predictions/{arm}/seal.json',[f'predictions/{arm}/{n}' for n in ('started.json','artifact.json','manifest.json')])
    return dict(predictions=len(artifact['predictions']),rejected=len(artifact['rejected']))

def finalize(root):
    from contract_evidence.collection.neural_candidates import augment_candidate_pool
    from contract_evidence.evaluations.neural_candidate_validation import validate_pool, pool_counts
    root=Path(root);verify_seal(root,'native-seal.json');verify_seal(root,'queries-seal.json');config=read(root/'config.json');queries=read(root/'queries.json');members=read(root/'query-membership.json')
    byarm={}
    for arm in ARMS[1:]:
        verify_seal(root,f'predictions/{arm}/seal.json');artifact=read(root/f'predictions/{arm}/artifact.json');validate_prediction_inventory(queries,artifact);byarm[arm]=artifact
    totals={arm:[] for arm in ARMS};paths=['native-seal.json','queries-seal.json']+[f'predictions/{a}/seal.json' for a in ARMS[1:]]
    for identifier in config['ids']:
        record=read(root/'inputs'/f'{identifier}.json');native=read(root/'native'/f'{identifier}.json')
        baseline=augment_candidate_pool(record,native,[],query_options=config['query_options'])
        for arm in ARMS:
            signals=[] if arm=='native' else [s for s in byarm[arm]['predictions'] if members[s['query_id']]==identifier]
            pool=baseline if arm=='native' else augment_candidate_pool(record,native,signals,query_options=config['query_options'])
            validation=validate_pool(record,native,pool,baseline)
            if validation['issues']:raise ValueError('Pool invariant failure '+identifier+' '+arm+': '+canonical(validation['issues']))
            path=f'pools/{arm}/{identifier}.json';write(root/path,dict(pool=pool,validation=validation,counts=pool_counts(pool)));paths.append(path);totals[arm].append(pool_counts(pool))
    write(root/'candidate-summary.json',dict(per_arm=totals,scope='source-validated candidate counts only; annotations unopened',references=dict(all_native_line='187/221',nonstyle_line='175/221',static_core='144/221',full_slice='155/221')));paths.append('candidate-summary.json')
    seal_files(root,'outputs-seal.json',paths)
    return dict(records=len(config['ids']),sealed=True)

def evaluate(root,annotations):
    from contract_evidence.evaluations.neural_candidate_validation import evaluate_sealed
    root=Path(root)
    # All transitive seals must pass before annotation file is read at all.
    verify_seal(root,'native-seal.json');verify_seal(root,'queries-seal.json');verify_seal(root,'outputs-seal.json')
    for arm in ARMS[1:]:verify_seal(root,f'predictions/{arm}/seal.json')
    result=evaluate_sealed(root,annotations)
    write(root/'evaluation.json',result);return result

def parser():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='stage',required=True)
    native=sub.add_parser('prepare-native');native.add_argument('--inputs',required=True);native.add_argument('--output',required=True);native.add_argument('--expected-count',type=int,default=143)
    for name in ('prepare-queries','finalize'):
        child=sub.add_parser(name);child.add_argument('--root',required=True)
    child=sub.add_parser('infer');child.add_argument('--root',required=True);child.add_argument('--arm',required=True,choices=ARMS[1:]);child.add_argument('--model',default='.models/Qwen2.5-Coder-3B-Instruct');child.add_argument('--model-provenance',default='work/small-model-candidates-20261112/model-provenance.json');child.add_argument('--adapter');child.add_argument('--adapter-identity');child.add_argument('--batch-size',type=int,default=4);child.add_argument('--max-length',type=int,default=3072)
    child=sub.add_parser('evaluate');child.add_argument('--root',required=True);child.add_argument('--annotations',required=True)
    return p

def main(argv=None):
    args=parser().parse_args(argv)
    if args.stage=='prepare-native':result=prepare_native(args.inputs,args.output,expected_count=args.expected_count)
    elif args.stage=='prepare-queries':result=prepare_queries(args.root)
    elif args.stage=='infer':result=infer(args.root,args.arm,args.model,args.model_provenance,adapter_path=args.adapter,adapter_identity_path=args.adapter_identity,batch_size=args.batch_size,max_length=args.max_length)
    elif args.stage=='finalize':result=finalize(args.root)
    else:result=evaluate(args.root,args.annotations)
    print(canonical(result),flush=True)

if __name__=='__main__':main()
