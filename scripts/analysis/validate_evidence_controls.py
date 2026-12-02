#!/usr/bin/env python3
"""Bounded stage7 controls, never followed by a dataset job."""
import argparse
import json
from pathlib import Path
import sys
import time

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from contract_evidence.common.schema import source_digest,digest
from scripts.experiments.run_smartbugs_evidence import (execute_evidence,call_evidence,validate_model_boundary,
    save,code_hashes,MODEL_PROFILES,DEFAULT_MODEL_PROFILE)

LABELS={'SWC-101':'Integer overflow or underflow','SWC-104':'Unchecked call return',
        'SWC-105':'Unauthorized withdrawal','SWC-107':'Reentrancy','no_target':'Retained candidates refuted'}


def controls():
    cases=[
      ('checked_call','SWC-104','refuted','contract C {function f(address a) public {bool ok=a.call("");require(ok);}}','a.call("")'),
      ('ignored_call','SWC-104','supported','contract C {function f(address a) public {a.call("");}}','a.call("")'),
      ('overwritten_flag','SWC-104','supported','contract C {function f(address a) public {bool ok=a.call("");ok=true;require(ok);}}','a.call("")'),
      ('applied_lock','SWC-107','refuted','contract C {bool locked;mapping(address=>uint) credit;modifier lock(){require(!locked);locked=true;_;locked=false;}function f() public lock {require(credit[msg.sender]>0);msg.sender.call.value(credit[msg.sender])("");credit[msg.sender]=0;}}','msg.sender.call.value(credit[msg.sender])("")'),
      ('missing_authorization','SWC-105','insufficient','contract C {function f(address a) public onlyOwner {a.transfer(1);}}','a.transfer(1)'),
      ('checked_library','SWC-101','refuted','library L {function sub(uint x,uint y) internal returns(uint){require(x>=y);return x-y;}}contract C {function f(uint a,uint b) public returns(uint){return L.sub(a,b);}}','L.sub(a,b)'),
    ]
    records=[];expected={}
    for name,category,verdict,body,quote in cases:
        source='pragma solidity ^0.4.26;'+body
        records.append(dict(id=name,source=source,filename='Control.sol',
            upstream_cost=dict(calls=0,usage=dict(input_tokens=0,output_tokens=0)),evidence=[dict(id='r',source='fixture',
            category=category,snapshot_id=source_digest(source),quotes=[quote])]))
        expected[name]=dict(status='incomplete' if verdict=='insufficient' else 'ok',verdict=verdict,
                            label=None if verdict=='insufficient' else 'no_target' if verdict=='refuted' else category)
    return records,expected


def assess_control(row,expected):
    label=(row.get('prediction') or {}).get('label')
    verdicts=[c.get('verdict') for c in row.get('checks',[])]
    wanted=expected.get('verdict')
    if 'target_verdict' in expected:
        targets={c['id'] for c in row.get('evidence_packet',{}).get('candidates',[]) if c['category']==expected['label']}
        verdicts=[c.get('verdict') for c in row.get('checks',[]) if c.get('candidate_id') in targets]
        wanted=expected['target_verdict']
    matched=(row.get('status')==expected['status'] and label==expected['label']
             and bool(verdicts) and all(v==wanted for v in verdicts))
    return dict(id=row.get('id'),matched=matched,expected=expected,status=row.get('status'),
                label=label,verdicts=verdicts,calls=row.get('calls'),usage=row.get('usage'),reason=row.get('reason'))


def make_grammar_compiler(tokenizer):
    """Exercise the same vocabulary-dependent compiler path as the local server."""
    import xgrammar as xgr
    from importlib.metadata import version
    model_config=json.loads((Path(tokenizer.name)/'config.json').read_text())
    vocab_size=model_config.get('vocab_size',model_config.get('text_config',{}).get('vocab_size'))
    if type(vocab_size) is not int or vocab_size<=0:raise ValueError('Invalid model vocabulary size')
    info=xgr.TokenizerInfo.from_huggingface(tokenizer.tokenizer,vocab_size=vocab_size)
    return xgr.GrammarCompiler(info,max_threads=8),dict(vocab_size=vocab_size,
        tokenizer_sha256=tokenizer.fingerprint,xgrammar_version=version('xgrammar'))


def validate_control_grammars(row,labels,compiler):
    """Compile every planned group and possible selection before control inference.

    This is backend compatibility, not semantic acceptance. Grounded selection
    templates cover possible candidates without inventing accepted verdicts;
    exact eligible-set and supplemental schemas remain runtime validated.
    """
    from contract_evidence.evidence.model.evidence_groups import select_packet
    from contract_evidence.evidence.runtime.evidence_inference import response_format,selection_format,output_constraint
    from contract_evidence.evidence.protocol.evidence_steps import response_format as step_format
    if row.get('protocol_version')==4:
        from contract_evidence.evidence.protocol.evidence_steps_v4 import response_format as step_format
    if row.get('protocol_version')==6:
        from contract_evidence.evidence.protocol.evidence_reasoning import response_format as step_format
    if row.get('protocol_version')==7:
        from contract_evidence.evidence.protocol.evidence_grounded import response_format as step_format
        from functools import partial
        step_format=partial(step_format,assessment_policy=row.get('assessment_policy'))
    if row.get('protocol_version') in (5,6,7):
        from contract_evidence.evidence.runtime.evidence_selection import response_format as selection_format
    packet=row['evidence_packet'];groups=row['request_plan']['groups'];schemas=[]
    if row['output_transport']!='compact_grammar':raise ValueError('Unsupported control output transport')
    for index,group in enumerate(groups):
        subset=select_packet(packet,group['candidate_ids'])
        schemas.append(('group',index,step_format(subset,labels) if row.get('protocol_version') in (4,5,6,7) else
                        response_format(subset,labels,request_gaps=True)))
    if not row.get('full_report') and (len(groups)>1 or row.get('protocol_version') in (4,5,6,7) and len(packet['candidates'])>1):
        if row.get('protocol_version')==7:
            from contract_evidence.evidence.runtime.evidence_selection_comparison import template_response_format
            schemas.append(('selection_template',None,template_response_format(packet)))
        else:
            schemas.append(('selection',None,selection_format(packet,labels)))
    proofs=[]
    for phase,index,schema in schemas:
        template_proof={}
        if phase=='selection_template':
            from contract_evidence.evidence.runtime.evidence_selection_comparison import POLICY
            represented=(list(schema['json_schema']['schema']['properties']['comparisons']['properties'])
                         if schema is not None else [])
            template_proof=dict(selection_policy=POLICY,scope='currently_citable_candidates_visible_packet_only',
                represented_candidate_ids=represented,
                unrepresented_candidate_ids=[c['id'] for c in packet['candidates'] if c['id'] not in represented],
                compiled=schema is not None)
            if schema is None:
                proofs.append(dict(phase=phase,group_index=index,reason='no_current_semantic_citation_scope',**template_proof))
                continue
        try:
            wire=output_constraint(schema,'compact_grammar')
            compiler.compile_grammar(wire['structured_outputs']['grammar'])
        except Exception as error:
            raise ValueError(f'control_output_grammar_incompatible: {phase} {index}: {error}') from error
        proofs.append(dict(phase=phase,group_index=index,wire_sha256=digest(wire),**template_proof))
    return proofs


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--model-profile',choices=MODEL_PROFILES,default=DEFAULT_MODEL_PROFILE)
    parser.add_argument('--run',action='store_true');args=parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=False)
    from contract_evidence.runtime.budget import LocalTokenizer
    profile=MODEL_PROFILES[args.model_profile]
    tokenizer=LocalTokenizer(profile['model_path'])
    records,expected=controls();frozen=code_hashes()
    config=dict(max_output_tokens=4096,context_window=98304,total_budget=1048576,timeout=600,tokenizer_sha256=tokenizer.fingerprint,
        execution_steps=True,temperature=1)
    config.update(profile,model_profile=args.model_profile)
    save(args.output/'records.json',records);save(args.output/'expected.json',expected);save(args.output/'labels.json',LABELS)
    save(args.output/'config.json',config);save(args.output/'code-hashes.json',frozen)
    compiler,metadata=make_grammar_compiler(tokenizer)
    backend=dict(status='pending',compiler=metadata,controls={},model_calls=0)
    save(args.output/'backend-preflight.json',backend)
    for record in records:
        row=call_evidence(record,LABELS,tokenizer,config,dry_run=True)
        validate_model_boundary(row,LABELS,record=record)
        if row['status']!='prepared':raise ValueError('Control preflight failed: '+record['id'])
        save(args.output/'preflight'/(record['id']+'.json'),row)
        try:backend['controls'][record['id']]=validate_control_grammars(row,LABELS,compiler)
        except Exception as error:
            backend.update(status='failed',failed_id=record['id'],error=str(error))
            save(args.output/'backend-preflight.json',backend)
            raise
        save(args.output/'backend-preflight.json',backend)
    backend['status']='passed';save(args.output/'backend-preflight.json',backend)
    if not args.run:return
    outcomes=[];started=time.time()
    for index,record in enumerate(records):
        if code_hashes()!=frozen:raise ValueError('Code changed after control freeze')
        print('running',index+1,record['id'],flush=True)
        row=execute_evidence(args.output/'actual'/(record['id']+'.json'),record,LABELS,tokenizer,config)
        outcome=assess_control(row,expected[record['id']]);outcomes.append(outcome)
        known=all(o['usage'] is not None for o in outcomes)
        report=dict(total=len(records),completed=len(outcomes),passed=sum(o['matched'] for o in outcomes),outcomes=outcomes,
            calls=sum(o['calls'] for o in outcomes),elapsed_seconds=time.time()-started,
            usage={k:sum(o['usage'][k] for o in outcomes) for k in ('input_tokens','output_tokens')} if known else None,
            status='running' if outcome['matched'] else 'stopped_control_failure',dataset_jobs_started=0)
        if len(outcomes)==len(records) and outcome['matched']:report['status']='passed'
        save(args.output/'report.json',report);print(json.dumps(outcome),flush=True)
        if not outcome['matched']:return


if __name__=='__main__':main()
