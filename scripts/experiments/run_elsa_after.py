#!/usr/bin/env python3
"""Freeze and queue the supplied ELSA OneShot/WI7 after a specific full run."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import contextlib
import copy
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
import traceback

CODE=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(CODE))
from contract_evidence.common.hashing import stream_digest
from contract_evidence.common.paths import script_path
from contract_evidence.baselines.elsa_original import (AuthorRuntime, TOOLS, ONE_SHOT, COT, COT_OS,
    MAIN_TOOLS, EXPERT_MAP, FAMILY_POLICY, WI3_SOURCE, swc_finding, analyze_original_report)
from contract_evidence.baselines.direct_baseline import source_material_sha256
from contract_evidence.evaluations.report_evaluation import evaluate_reports
from contract_evidence.common.schema import digest
from scripts.runtime import owned_processes as owners
from scripts.experiments.run_paired_experiment import execute_once, now, read, save

DATASET='SmartBugs-curated'
IMAGES={'honeybadger':'smartbugs/honeybadger:ff30c9a','osiris':'smartbugs/osiris:d1ecc37',
        'oyente':'smartbugs/oyente:480e725','manticore':'smartbugs/manticore:0.3.7'}


def sha(path):
    return stream_digest(path, chunk_size=1024 * 1024, open_file=Path(path).open)


def verify_freeze(out):
    verify_manifest(out,'freeze.json')


def verify_manifest(out,name):
    for name,expected in read(out/name)['files'].items():
        if sha(out/name)!=expected:raise ValueError('Frozen input/code changed: '+name)


def verify_external_files(files):
    for path,expected in files.items():
        if sha(path)!=expected:raise ValueError('External native runtime changed: '+path)


def external_runtime_files(root,compilers):
    paths={Path(p) for p in compilers}
    # Include installed analyzers, dependencies, interpreter and Java runtime, not just version strings.
    for directory in [root/'.venv-elsa',root/'.venv-mythril',root/'.local-runtime/java8',
                      (root/'.venv-elsa/bin/python').resolve().parents[1]]:
        paths.update(p for p in directory.rglob('*') if p.is_file()
                     and '__pycache__' not in p.parts and p.suffix not in ('.pyc','.pyo'))
    paths.add(root/'.local-runtime/npm/lib/node_modules/@smartdec/smartcheck/jdeploy-bundle/smartcheck-2.0-jar-with-dependencies.jar')
    return {str(p):sha(p) for p in sorted(paths)}


def predecessor_alive(identities):
    if set(identities)!={'worker_pid','supervisor_pid'} or any(
            not v.get('pid') or not v.get('start_ticks') for v in identities.values()):
        raise ValueError('Missing predecessor process lifetime')
    return any(owners.same_process(v) for v in identities.values())


def freeze_predecessor_results(out,pred,records):
    from scripts.audits.evaluate_supported_reports import _evaluate_experiment
    dest=out/'predecessor-results';dest.mkdir()
    identities=[];original_hashes={}
    for index in range(len(records)):
        path=pred/'runs'/DATASET/'evidence_only'/f'{index:06}.json'
        row=read(path)
        identities.append({k:row.get(k) for k in ('id','execution_state','source_material_sha256')})
        original_hashes[str(path)]=sha(path)
    validate_completed_rows(records,identities)
    report,projected=_evaluate_experiment(pred,DATASET)
    verify_external_files(original_hashes)
    save(dest/'report.json',report);save(dest/'projected-rows.json',projected)
    save(dest/'source-result-hashes.json',original_hashes)
    save(dest/'freeze.json',dict(files={p.name:sha(p) for p in dest.iterdir() if p.is_file()}))


def read_predecessor_report(out):
    verify_manifest(out/'predecessor-results','freeze.json')
    return read(out/'predecessor-results/report.json')


def completion_gate(progress,total,worker_alive):
    if progress.get('state') in ('failed','interrupted','stopped_by_user','cancelled'):
        return 'predecessor_not_completed'
    if progress.get('state')!='completed':return 'waiting'
    if progress.get('total')!=total or progress.get('finished')!=total:return 'invalid_completion'
    return 'waiting_for_worker_exit' if worker_alive else 'ready'


def validate_completed_rows(records,rows):
    indexed={r['id']:r for r in rows}
    if len(indexed)!=len(rows) or set(indexed)!={r['id'] for r in records}:
        raise ValueError('Missing or duplicate predecessor results')
    for record in records:
        row=indexed[record['id']]
        if row.get('execution_state')!='terminal' or row.get('source_material_sha256')!=source_material_sha256(record):
            raise ValueError('Predecessor source/terminal identity mismatch: '+record['id'])


def claim_queue(out):
    with (out/'queue.started').open('x') as stream:
        stream.write(now()+'\n');stream.flush();os.fsync(stream.fileno())


def score_original(records,rows,labels,policy):
    extras=sorted({f'SWC-{i:03}' for i in range(1,999)}-set(labels))
    return evaluate_reports(records,rows,labels,additional_labels=extras,family_policy=policy)


def inference_record(record):
    return {k:copy.deepcopy(record[k]) for k in ('id','source','compiler_ast')}


def predecessor_state(pred,total):
    progress=read(pred/'progress.json')
    if completion_gate(progress,total,False)=='ready':
        lifecycle=read(pred/'lifecycle.json')
        if lifecycle.get('state')!='completed':raise ValueError('Predecessor lifecycle not completed')
        for key in ('worker_pid','supervisor_pid'):
            pid=lifecycle.get(key)
            if pid:
                try:identity=owners.identity(pid)
                except (OSError,RuntimeError):continue
                if str(pred) in ' '.join(identity.get('cmdline',[])):
                    raise ValueError('Completed predecessor process has not exited')
        return {},True
    return {key:owners.identity(progress[key]) for key in ('worker_pid','supervisor_pid')},False


def prepare_features(out,author,records,python):
    sandbox=out/'feature-runtime'
    source=sandbox/'datasets/smartbugs_curated';source.mkdir(parents=True)
    scripts=sandbox/'smartbugs_curated/key_feature_extract'
    shutil.copytree(author/'smartbugs_curated/key_feature_extract',scripts,
                    ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    for record in records:
        (source/(record['id']+'.sol')).write_text(record['source'])
    commands=[f'SWC-{n}_detect.py' for n in (101,104,105,107,114,116,120,128)]+['combine.py']
    for name in commands:
        with (sandbox/(name+'.log')).open('x') as stream:
            subprocess.run([python,'-B',str(scripts/name)],cwd=sandbox,stdout=stream,stderr=subprocess.STDOUT,
                check=True,timeout=120,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'))
    dest=out/'author/result/key_feature_extract/combine';dest.mkdir(parents=True,exist_ok=True)
    manifest={}
    for record in records:
        ident=record['id'];name=ident+'.sol.txt'
        shutil.copy2(sandbox/'result/key_feature_extract/combine'/name,dest/name)
        manifest[ident]=dict(path=str(dest/name),sha256=sha(dest/name))
    save(out/'feature-inputs.json',manifest)
    return manifest


def profile_tools(config):
    tools=tuple(config.get('tools',TOOLS))
    if tools not in (TOOLS,MAIN_TOOLS):raise ValueError('Unsupported ELSA tool profile')
    if config.get('profile')==COT_OS and tools!=MAIN_TOOLS:raise ValueError('CoT OS requires three tools')
    return tools


def prepare(out,predecessor,author,profile='elsa_original_wi7'):
    from contract_evidence.runtime.budget import LocalTokenizer
    from scripts.data.collect_elsa143 import select_compiler, local_tool_specs
    if out.exists():raise FileExistsError(out)
    out.mkdir(parents=True)
    config=read(predecessor/'config.json')
    if profile not in ('elsa_original_wi7',COT_OS):raise ValueError('Unknown ELSA profile')
    cot=profile==COT_OS;tools=MAIN_TOOLS if cot else TOOLS
    predecessor_processes,completed=predecessor_state(predecessor,143)
    assert config['model']=='Qwen3.6-27B-FP8' and config['temperature']==1
    records=read(predecessor/'inputs'/DATASET/'records.json')
    assert len(records)==143 and len({r['id'] for r in records})==143
    for name in ['contract_evidence','scripts','tests']:
        shutil.copytree(CODE/name,out/'code_snapshot'/name,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    shutil.copytree(author,out/'author',ignore=shutil.ignore_patterns('__pycache__','*.pyc','.git','result'))
    original={str(p.relative_to(author)):sha(p) for p in author.rglob('*') if p.is_file()
              and not any(v in p.relative_to(author).parts for v in ('__pycache__','.git','result'))
              and p.suffix!='.pyc'}
    save(out/'author-original-manifest.json',dict(source=str(author),files=original))
    (out/'inputs').mkdir();(out/'sources').mkdir()
    for name in ['records.json','labels.json']:
        shutil.copy2(predecessor/'inputs'/DATASET/name,out/'inputs'/name)
    audit_path=CODE/'work/elsa-paper-evaluation-20261103/dataset-audit.json'
    audit={r['id']:r for r in read(audit_path)['per_id']}
    shutil.copy2(audit_path,out/'source-correspondence-audit.json')
    runtime=AuthorRuntime(out/'author');clean=runtime.functions(ONE_SHOT+'mythril.py')['clean_solidity_comments']
    native_specs,_=local_tool_specs(CODE,out/'native-versions')
    compilers={};aliases={};compiled_paths={}
    for record in records:
        ident=record['id'];p=out/'sources'/(ident+'.sol');p.write_text(record['source'])
        assert sha(p)==audit[ident]['source_sha256']
        compiler=select_compiler(record['source'],CODE/'.local-runtime/solcx')
        if compiler is None:raise ValueError('Missing installed compatible compiler: '+ident)
        compilers[ident]=str(compiler)
        compiled_paths[str(compiler)]=sha(compiler)
        if len(clean(record['source']))>12000:
            originals=audit[ident]['local_originals'];names={Path(x['path']).name for x in originals}
            if len(names)!=1:raise ValueError('Ambiguous compressed-source correspondence: '+ident)
            name=next(iter(names));origin=author/'datasets/smartbugs_curated'/name
            if sha(origin) not in {x['sha256'] for x in originals}:raise ValueError('Author source changed: '+ident)
            compressed=author/'datasets/smartbugs_curated_compress'/name
            alias=out/'author/datasets/smartbugs_curated_compress'/(ident+('.sol' if cot else '.sol.sol'))
            shutil.copy2(compressed,alias)
            aliases[ident]=dict(original=str(origin),original_sha256=sha(origin),compressed=str(compressed),
                               compressed_sha256=sha(compressed),alias=str(alias),alias_sha256=sha(alias))
    docker=['docker','-H','unix://'+str(CODE/'.local-runtime/docker-run/docker.sock')]
    images={}
    for tool,tag in ({} if cot else IMAGES).items():
        result=subprocess.run(docker+['image','inspect',tag,'--format','{{.Id}}'],capture_output=True,text=True,check=True)
        images[tool]=dict(tag=tag,id=result.stdout.strip())
    config={k:config[k] for k in ('model','model_path','api_base','context_window','max_output_tokens',
        'thinking_token_budget','total_budget','temperature','tokenizer_sha256','service','timeout','family_policy','python')}
    config.update(created_at=now(),project_root=str(CODE),predecessor=str(predecessor),
        predecessor_processes=predecessor_processes,predecessor_already_completed=completed,
        profile=profile,tools=list(tools),
        predecessor_freeze_sha256=sha(predecessor/'freeze.json'),predecessor_config_sha256=sha(predecessor/'config.json'),
        author_root=str(out/'author'),source_author=str(author),docker=docker,images=images,compilers=compilers,
        compiler_hashes=compiled_paths,native_timeout=360,native_workers=4,native_specs=native_specs,
        model_predictions_reused=False,native_predictions_reused=False,automatic_restart=False,
        primary_variant='ELSA-original-OneShot-WI7',os_selection='not_run_no_external_target_tool_mapping',
        adaptations=['Local Qwen3.6-27B-FP8 replaces GPT; temperature 1 including AST summaries.',
            'AST summaries reserve 2048 thinking plus original1024 answer; trials capped8192.',
            'Execute original author functions; isolated neutral single-file paths and .sol.sol compression aliases.',
            'Native command paths/compiler selection adapted to Linux; Docker images pinned, Oyente480e725 replaces unavailable d1ecc37.',
            'Manticore symbolic CLI retains author first source contract and Z3 solver; unrelated live-chain/WSL wrapper removed.',
            'Slither native stdout/stderr merged without original cosmetic section headings.',
            'Native jobs bounded360s; failed/timeout jobs unavailable, never successful safe votes.',
            'Original filters and latin-1 readers preserved, including BOM behavior.',
            'Complete requests must fit98304 and per-contract1048576; failed calls retained, no retry.',
            'Seven-tool WI differs from paper three-tool OS; no truth-based optimal selection.'])
    if cot:
        if config['family_policy']!=FAMILY_POLICY:raise ValueError('Fixed OS family policy mismatch')
        config.update(primary_variant='ELSA-CoT-OS-fixed-experts',os_selection='predeclared_post_consensus_all_targets',
            expert_map_sha256=digest(EXPERT_MAP),wi3_source=WI3_SOURCE,
            adaptations=[
                'Investigator-designed target-family to tool mapping; not the unpublished author map or matched paper reproduction.',
                'All three unchanged SmartBugs CoT pipelines per contract; family-first post-consensus expert selection over all nine targets.',
                'One original consensus winner per tool may suppress other families owned by that expert.',
                'Local Qwen3.6-27B-FP8 replaces GPT; temperature1, thinking2048, output8192; AST summary output3072.',
                'Original eight feature extractors on neutral frozen sources; no ZKP-specific learned model for SmartBugs.',
                'Original author compression with CoT basename cNNN; original filters and latin-1 readers retained.',
                'Three native Linux command adapters, installed compatible compilers, timeout360s; missing experts unassessed, no fallback.',
                'Slither stdout/stderr merged without cosmetic author headings; all calls accounted, context98304 and budget1048576.',
                'Valid unmapped SWCs remain reported extras; malformed winners incomplete, never safe negatives.',
                'WI3 derived from same calls using unmodified ZKP CoT three-weight author function; not supplied SmartBugs WI7.'])
        save(out/'expert-map.json',dict(schema=COT_OS,family_policy=FAMILY_POLICY,map=EXPERT_MAP,
            map_sha256=digest(EXPERT_MAP),investigator_designed=True,truth_used=False,
            protocol='post_consensus_all_targets_no_fallback',wi3_source=WI3_SOURCE))
        shutil.copy2(CODE/'docs/superpowers/specs/2026-11-11-elsa-cot-os-design.md',out/'protocol.md')
        prepare_features(out,author,records,config['python'])
    if completed:freeze_predecessor_results(out,predecessor,records)
    save(out/'config.json',config);save(out/'compression-aliases.json',aliases)
    save(out/'external-runtime.json',dict(files=external_runtime_files(CODE,compiled_paths)))
    tokenizer=LocalTokenizer(config['model_path'])
    if tokenizer.fingerprint!=config['tokenizer_sha256']:raise ValueError('Tokenizer changed')
    proofs=[]
    for record in records:
        runtime=AuthorRuntime(out/'author');chunks=runtime.chunks(record['compiler_ast']['ast'])
        counts=[];module=runtime.functions('smartbugs_curated/sol_process/solc-process.py')
        class Capture(BaseException):pass
        def capture(**payload):
            counts.append(tokenizer.count(payload['messages']));raise Capture()
        from types import SimpleNamespace
        module['openai']=SimpleNamespace(ChatCompletion=SimpleNamespace(create=capture))
        for chunk in chunks:
            try:module['summarize_content'](chunk)
            except Capture:pass
        proof=dict(id=record['id'],source_material_sha256=source_material_sha256(record),
            structure_chunks=len(chunks),summary_max_input_tokens=max(counts,default=0),trial_lower_bounds={})
        for tool in tools:
            module=runtime.functions((COT if cot else ONE_SHOT)+tool+'.py');prompts=[]
            capture_prompt=lambda prompt:prompts.append(prompt) or 'SWC-000: No vulnerabilities found.'
            module['send_full_text_to_gpt' if cot else 'send_to_gpt']=capture_prompt
            with contextlib.redirect_stdout(io.StringIO()):
                if cot:
                    module['analyze_with_gpt_in_three_rounds']('Native report placeholder',clean(record['source']),'',record['id'],K=1)
                else:
                    module['analyze_common_vulnerabilities_with_gpt']('Native report placeholder',clean(record['source']),record['id']+'.sol','')
            prompt_counts=[tokenizer.count([dict(role='user',content=p)]) for p in prompts]
            proof['trial_lower_bounds'][tool]=prompt_counts if cot else prompt_counts[0]
            if max(prompt_counts)+config['max_output_tokens']>config['context_window']:
                raise ValueError('Author trial lower bound does not fit: '+record['id'])
        if max(counts,default=0)+3072>config['context_window']:raise ValueError('Summary does not fit')
        proofs.append(proof)
    save(out/'preflight.json',dict(model_calls=0,samples=proofs,
        final_prompt_check='Runtime exact-tokenizer check after paid structure summary and native report.'))
    files={str(p.relative_to(out)):sha(p) for p in out.rglob('*') if p.is_file()}
    save(out/'freeze.json',dict(created_at=now(),files=files))
    save(out/'progress.json',dict(state='prepared',total=143,finished=0,model_calls=0,updated_at=now()))
    return dict(output=str(out),state='prepared',model_calls=0,source_files=len(original))


def native_command(out,config,record,tool,archive):
    root=Path(config['project_root']);source=out/'sources'/(record['id']+'.sol')
    compiler=Path(config['compilers'][record['id']]);env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1')
    cleanup=None
    if tool=='slither':
        command=[str(root/'.venv-elsa/bin/slither'),str(source),'--solc',str(compiler),'--disable-color','--fail-none']
    elif tool=='mythril':
        cache=archive/'cache';cache.mkdir();env.update(MYTHRIL_DIR=str(cache),SOLCX_BINARY_PATH=str(compiler.parent),SOLC=str(compiler))
        command=[str(root/'.venv-mythril/bin/myth'),'analyze',str(source),'--solv',compiler.name.removeprefix('solc-v'),
                 '--no-onchain-data','--execution-timeout','300','--create-timeout','30']
    elif tool=='smartcheck':
        command=[str(root/'.local-runtime/java8/bin/java'),'-jar',
            str(root/'.local-runtime/npm/lib/node_modules/@smartdec/smartcheck/jdeploy-bundle/smartcheck-2.0-jar-with-dependencies.jar'),'-p',str(source)]
    else:
        name='elsa-'+hashlib.sha256(str(out).encode()).hexdigest()[:12]+'-'+record['id']+'-'+tool
        work=archive/'container-work';work.mkdir()
        image=config['images'][tool]['id'];prefix=config['docker']
        command=prefix+['run','--rm','--name',name,'--label','elsa-experiment='+str(out),
            '--network','none','--cpus','1','--memory','8g','--pids-limit','256',
            '-v',str(source)+':/input/code.sol:ro','-v',str(compiler)+':/compiler/solc:ro',
            '-v',str(work)+':/work','--entrypoint','/bin/sh',image,'-c']
        if tool=='manticore':
            names=re.findall(r'\bcontract\s+(\w+)',record['source'])
            if not names:raise ValueError('No source contract for Manticore')
            command+=['export PATH=/compiler:$PATH; cd /work; exec manticore --no-colors --smt.solver z3 --contract '+names[0]+' /input/code.sol']
        else:
            cli={'oyente':'/oyente/oyente/oyente.py','osiris':'osiris/osiris.py','honeybadger':'honeybadger/honeybadger.py'}[tool]
            command+=['export PATH=/compiler:$PATH; exec python '+cli+' -glt 270 -s /input/code.sol']
        cleanup=prefix+['rm','-f',name]
    return command,env,cleanup


def collect_native(out,config,record,tool):
    archive=out/'native'/record['id']/tool;archive.mkdir(parents=True,exist_ok=False)
    result=dict(id=record['id'],tool=tool,source_material_sha256=source_material_sha256(record),
                started_at=now(),timeout_seconds=config['native_timeout'],status='failed')
    started=time.monotonic()
    raw=archive/'native.txt'
    cleanup=None;process=None
    try:
        command,env,cleanup=native_command(out,config,record,tool,archive)
        result['argv']=command
        with raw.open('xb') as stream:
            process=subprocess.Popen(command,stdout=stream,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,
                env=env,start_new_session=True,cwd=archive)
            try:result['process']=owners.identity(process.pid)
            except (OSError,RuntimeError):
                if process.poll() is None:raise
                result['process']=None  # Fast successful exits need no live ownership handle.
            save(archive/'execution.json',result)
            code=process.wait(timeout=config['native_timeout'])
            result.update(returncode=code,status='ok' if code==0 or tool=='mythril' and code==1 else 'failed')
    except subprocess.TimeoutExpired:
        result['status']='timeout'
    except Exception as error:
        result.update(status='failed',error=type(error).__name__+': '+str(error))
    finally:
        if process is not None and process.poll() is None:
            try:
                if result.get('process'):result['process_cleanup']=owners.stop_owned(result['process'])
                else:os.killpg(process.pid,signal.SIGKILL)
                process.wait(timeout=5)
            except Exception as error:result['process_cleanup_error']=type(error).__name__+': '+str(error)
        if process is not None:result['returncode']=process.returncode
        if cleanup:
            try:
                cleaned=subprocess.run(cleanup,capture_output=True,text=True,timeout=30)
                if cleaned.returncode:
                    result['cleanup_error']=cleaned.stderr.strip() or 'cleanup exit '+str(cleaned.returncode)
            except Exception as error:result['cleanup_error']=type(error).__name__+': '+str(error)
    if not raw.exists():raw.write_bytes(b'')
    text=raw.read_text(errors='replace')
    if re.search(r'Traceback \(most recent call last\)|No module named|exec format error',text):result['status']='failed'
    result.update(finished_at=now(),elapsed_seconds=time.monotonic()-started,raw_sha256=sha(raw))
    save(archive/'execution.json',result)
    if result['status']=='ok':
        dest=out/'author/result'/(tool+'_tool_analysis');dest.mkdir(parents=True,exist_ok=True)
        name=record['id']+('.sol.txt' if tool in ('mythril','slither') else '.txt')
        shutil.copy2(raw,dest/name)
    return result


def prepare_native(out,config,records):
    tools=profile_tools(config)
    runtime_files=read(out/'external-runtime.json')['files']
    verify_external_files(runtime_files)
    save(out/'native-runtime-check.json',dict(verified_at=now(),files=len(runtime_files),
        manifest_sha256=sha(out/'external-runtime.json'),compiler_hashes=config['compiler_hashes']))
    statuses=[]
    with ThreadPoolExecutor(max_workers=config['native_workers']) as pool:
        jobs=[pool.submit(collect_native,out,config,r,t) for r in records for t in tools]
        for future in as_completed(jobs):
            statuses.append(future.result())
            save(out/'progress.json',dict(state='native_preparation',total=143,finished=0,model_calls=0,
                native_finished=len(statuses),native_total=len(records)*len(tools),updated_at=now()))
    for tool in tools:
        path=out/'author/smartbugs_curated/important_extract_filter'/(tool+'.py')
        with (out/(tool+'-filter.log')).open('x') as stream:
            subprocess.run([config['python'],'-B',str(path)],stdout=stream,stderr=subprocess.STDOUT,
                           check=True,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'),timeout=120)
    reports={r['id']:{} for r in records}
    for item in statuses:
        ident,tool=item['id'],item['tool']
        path=out/'author/result'/(tool+'_tool_analysis_filter')/(ident+'.sol.txt')
        reports[ident][tool]=dict(status=item['status'],path=str(path),available=item['status']=='ok' and path.is_file(),
            filtered_sha256=sha(path) if path.exists() else None,
            execution=str(out/'native'/ident/tool/'execution.json'))
    save(out/'native-inputs.json',reports)
    save(out/'native-summary.json',dict(total=len(statuses),statuses=dict(Counter(x['status'] for x in statuses)),
        per_tool={t:dict(Counter(x['status'] for x in statuses if x['tool']==t)) for t in tools}))
    verify_external_files(runtime_files)
    manifest={str(p.relative_to(out)):sha(p) for p in (out/'native').rglob('*') if p.is_file()}
    manifest.update({str(Path(v['path']).relative_to(out)):v['filtered_sha256']
                     for report in reports.values() for v in report.values() if v['filtered_sha256']})
    manifest.update({p:sha(out/p) for p in ('native-inputs.json','native-summary.json','native-runtime-check.json')})
    save(out/'native-freeze.json',dict(files=manifest,model_calls=0,finished_at=now()))
    return reports


def derived_reports(records,rows,labels,policy):
    reports={}
    for arm in ('wi3',*MAIN_TOOLS):
        projected=[]
        for row in rows:
            item={key:copy.deepcopy(row[key]) for key in ('id','calls','usage','upstream_cost','known_usage') if key in row}
            if isinstance(row.get('ledger'),list):
                item['ledger']=[dict(usage=copy.deepcopy(e.get('usage')) if isinstance(e,dict) else None)
                                for e in row['ledger']]
            if arm=='wi3':
                winner=row.get('wi3_winner')
                winners=[winner] if winner else []
                status=row['status']
            else:
                state=row['tools'][arm]
                winners=state.get('winner') or []
                status='ok' if state['status']=='ok' else 'incomplete'
            valid=isinstance(winners,list) and len(winners)<=1 and all(
                isinstance(w,str) and re.fullmatch(r'SWC-[0-9]{3}',w) for w in winners)
            if not valid:winners=[];status='incomplete'
            item.update(status=status,findings=[swc_finding(w,arm,'Derived from shared author CoT calls')
                        for w in winners if w!='SWC-000'])
            projected.append(item)
        report=score_original(records,projected,labels,policy)
        report['inference_cost_scope']='Shared full three-tool CoT execution; do not sum costs across derived arms'
        reports[arm]=report
    return reports


def evaluate_finished(out,config,records):
    labels=read(out/'inputs/labels.json');rows=[]
    for index,record in enumerate(records):
        row=read(out/'runs'/f'{index:06}.json')
        if row['execution_state']!='terminal' or row['source_material_sha256']!=source_material_sha256(record):
            raise ValueError('ELSA terminal identity changed')
        rows.append(row)
    ours=read_predecessor_report(out)
    elsa=score_original(records,rows,labels,config['family_policy'])
    comparison=dict(schema='ours-vs-original-elsa-wi7-v1',samples=len(records),complete=True,
        reports=dict(ours=ours,elsa=elsa),primary_metrics='family_metrics',
        protocol=dict(elsa_variant=config['primary_variant'],model=config['model'],
            matched_paper_reproduction=False,adaptations=config['adaptations'],
            os_selection=config['os_selection'],all_terminal_samples_scored=True))
    if config.get('profile')==COT_OS:
        comparison.update(schema='ours-vs-elsa-cot-os-fixed-v1',
            secondary_reports=derived_reports(records,rows,labels,config['family_policy']))
        comparison['protocol'].update(expert_map=EXPERT_MAP,expert_map_sha256=digest(EXPERT_MAP),
            wi3_source=WI3_SOURCE,investigator_designed_mapping=True)
    save(out/'comparison.json',comparison)
    details={arm:{r['id']:r for r in report['family_metrics']['per_sample']}
             for arm,report in comparison['reports'].items()}
    with (out/'per-contract.csv').open('x',encoding='utf-8-sig',newline='') as stream:
        writer=csv.writer(stream);writer.writerow(['id','truth','ours_report','elsa_report','ours_bucket','elsa_bucket'])
        for record in records:
            ident=record['id'];a,b=details['ours'][ident],details['elsa'][ident]
            writer.writerow([ident,'|'.join(a['truth_categories']),'|'.join(a['reported_categories']),
                             '|'.join(b['reported_categories']),a['bucket'],b['bucket']])
    return comparison


def worker(out):
    config=read(out/'config.json');pred=Path(config['predecessor']);records=read(out/'inputs/records.json')
    state=dict(state='waiting',total=143,finished=0,model_calls=0,started_at=now())
    def publish(**values):
        state.update(values,updated_at=now());save(out/'progress.json',state)
    try:
        verify_freeze(out)
        if Path(__file__).resolve()!=script_path('run_elsa_after.py', out/'code_snapshot'):raise ValueError('Use frozen driver')
        while not config.get('predecessor_already_completed'):
            if (out/'cancel.requested').exists():publish(state='cancelled');return
            p=read(pred/'progress.json');alive=predecessor_alive(config['predecessor_processes'])
            gate=completion_gate(p,len(records),alive)
            publish(state='waiting',predecessor_finished=p.get('finished'),predecessor_total=p.get('total'),gate=gate)
            if gate=='ready':break
            if gate in ('predecessor_not_completed','invalid_completion'):
                publish(state='held',reason=gate);return
            time.sleep(30)
        verify_freeze(out)
        if sha(pred/'freeze.json')!=config['predecessor_freeze_sha256'] or sha(pred/'config.json')!=config['predecessor_config_sha256']:
            raise ValueError('Predecessor configuration changed')
        if config.get('predecessor_already_completed'):read_predecessor_report(out)
        else:freeze_predecessor_results(out,pred,records)
        owners.adopt(config['service'])
        native=prepare_native(out,config,records)
        verify_manifest(out,'native-freeze.json')
        verify_freeze(out)
        from contract_evidence.runtime.budget import LocalTokenizer
        tokenizer=LocalTokenizer(config['model_path'])
        if tokenizer.fingerprint!=config['tokenizer_sha256']:raise ValueError('Tokenizer changed')
        features=read(out/'feature-inputs.json') if config.get('profile')==COT_OS else {}
        for index,record in enumerate(records):
            if (out/'cancel.requested').exists():publish(state='cancelled');return
            owners.adopt(config['service'])
            publish(state='running',finished=index,current=record['id'])
            args={k:config[k] for k in ('model','api_base','temperature','context_window','max_output_tokens',
                'thinking_token_budget','total_budget','timeout')}
            with (out/(record['id']+'-author.log')).open('x') as log:
                def analyze(callback):
                    def progress(row):
                        callback(row)
                        publish(current_calls=row['calls'],current_phase=row['ledger'][-1]['phase'] if row['ledger'] else None)
                    return analyze_original_report(inference_record(record),author_root=out/'author',
                        native_reports=native[record['id']],tokenizer=tokenizer,on_progress=progress,log=log,
                        profile=config.get('profile','elsa_original_wi7'),feature_input=features.get(record['id']),**args)
                row=execute_once(out/'runs'/f'{index:06}.json',record['id'],analyze,
                    initial=dict(model=config['model'],mode=config.get('profile','elsa_original_wi7'),findings=[],
                        source_material_sha256=source_material_sha256(record),
                        upstream_cost=dict(calls=0,usage=dict(input_tokens=0,output_tokens=0))),allow_unknown_usage=True)
            publish(finished=index+1,model_calls=state['model_calls']+row['calls'],last_status=row['status'])
        verify_freeze(out)
        verify_manifest(out,'native-freeze.json')
        comparison=evaluate_finished(out,config,records)
        publish(state='completed',finished=143,current=None,finished_at=now(),comparison=str(out/'comparison.json'),
            metrics={arm:r['family_metrics']['contract_metrics'] for arm,r in comparison['reports'].items()})
    except BaseException as error:
        publish(state='failed',error=type(error).__name__+': '+str(error),traceback=traceback.format_exc());raise


def start(out):
    verify_freeze(out);config=read(out/'config.json');claim_queue(out)
    command=[config['python'],'-B','-u',str(script_path('run_elsa_after.py', out/'code_snapshot')),'worker','--output',str(out)]
    with (out/'queue.log').open('x') as stream:
        process=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT,
            cwd=out,start_new_session=True,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'))
    identity=owners.identity(process.pid)
    save(out/'process.json',dict(process=identity,command=command,launched_at=now(),automatic_restart=False))
    return dict(state='queued',process=identity,output=str(out))


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('command',choices=['prepare','start','worker'])
    parser.add_argument('--output',type=Path,required=True);parser.add_argument('--predecessor',type=Path)
    parser.add_argument('--author',type=Path)
    parser.add_argument('--profile',choices=['elsa_original_wi7',COT_OS],default='elsa_original_wi7')
    args=parser.parse_args();out=args.output.resolve()
    if args.command=='prepare':result=prepare(out,args.predecessor.resolve(),args.author.resolve(),args.profile)
    elif args.command=='start':result=start(out)
    else:result=worker(out)
    if result is not None:print(json.dumps(result),flush=True)


if __name__=='__main__':main()
