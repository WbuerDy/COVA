#!/usr/bin/env python3
"""Collect only frozen admitted public train/validation Slither/SmartCheck inputs."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path: sys.path.insert(0, str(ROOT))
from contract_evidence.data.neural_native_supervision import build_native_allowlist
from contract_evidence.learning.small_model_training import atomic_json, file_sha256, sha256
from contract_evidence.learning.neural_anchor_schema import ALLOWED_SWC_IDS
from contract_evidence.common.taxonomy import TOOL_CATEGORY_MAPS


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data', default='datasets/neural-anchors-public-20261117-v2')
    p.add_argument('--output', default='datasets/neural-native-public-20261117')
    p.add_argument('--archive', default='work/neural-recall90-20261117/native-collection')
    p.add_argument('--workers', type=int, default=8)
    p.add_argument('--timeout', type=float, default=30)
    p.add_argument('--preflight-only', action='store_true')
    p.add_argument('--collect', action='store_true')
    p.add_argument('--build-only', action='store_true')
    return p


def validate_collection_budget(args):
    if not 1 <= args.workers <= 8: raise ValueError('workers must be within 1..8')
    if not 0 < args.timeout <= 30: raise ValueError('timeout must be within (0,30]')
    if sum((args.preflight_only, args.collect, args.build_only)) > 1: raise ValueError('choose one collection stage')


def tool_specs(root, versions):
    root = Path(root).resolve()
    return [dict(tool='slither', format='slither', requires_compiler=True,
        argv=[str(root/'.venv-elsa/bin/slither'), '{source}', '--solc', '{compiler}', '--json', '-', '--disable-color', '--fail-none'],
        category_map=TOOL_CATEGORY_MAPS['slither'], version=versions['slither']),
        dict(tool='smartcheck', format='smartcheck', requires_compiler=False,
        argv=[str(root/'.local-runtime/java8/bin/java'), '-jar',
            str(root/'.local-runtime/npm/lib/node_modules/@smartdec/smartcheck/jdeploy-bundle/smartcheck-2.0-jar-with-dependencies.jar'), '-p', '{source}'],
        category_map=TOOL_CATEGORY_MAPS['smartcheck'], version=versions['smartcheck'])]


def tool_preflight(archive):
    from scripts.data.collect_elsa143 import execute_archived
    archive = Path(archive); archive.mkdir(parents=True, exist_ok=True)
    slither = ROOT/'.venv-elsa/bin/slither'; java = ROOT/'.local-runtime/java8/bin/java'
    jar = ROOT/'.local-runtime/npm/lib/node_modules/@smartdec/smartcheck/jdeploy-bundle/smartcheck-2.0-jar-with-dependencies.jar'
    package = jar.parents[1]/'package.json'
    probe = ROOT/'.venv-elsa/bin/python'
    for path in (slither, java, jar, package, probe):
        if not path.is_file(): raise ValueError('cached native tool missing: '+str(path))
    versions = {}
    for name, argv in [('slither', [str(slither),'--version']), ('java', [str(java),'-version']),
                       ('packages', [str(probe),'-c','import importlib.metadata,json; print(json.dumps({p:importlib.metadata.version(p) for p in ("slither-analyzer","crytic-compile")}))'])]:
        result = execute_archived(argv, archive/name, 10)
        if result['status'] != 'ok': raise ValueError('native tool version preflight failed: '+name)
        versions[name] = dict(execution=result, stdout=(archive/name/'stdout.txt').read_text(), stderr=(archive/name/'stderr.txt').read_text())
    packages = json.loads(versions['packages']['stdout'])
    if packages != {'slither-analyzer':'0.11.5','crytic-compile':'0.3.11'}:
        raise ValueError('cached Slither/crytic version changed')
    if '1.8.0_504' not in versions['java']['stderr'] + versions['java']['stdout']:
        raise ValueError('cached Java8 version changed')
    npm = json.loads(package.read_text())
    if npm['version'] != '2.0.1': raise ValueError('cached SmartCheck package version changed')
    return dict(slither=dict(version='0.11.5', crytic_compile='0.3.11', executable_sha256=file_sha256(slither), probe=versions['slither']),
                smartcheck=dict(version='2.0.1', java_version='1.8.0_504', java_sha256=file_sha256(java),
                    jar_sha256=file_sha256(jar), package_sha256=file_sha256(package), probe=versions['java']), packages=versions['packages'])


def collect_one(item, archive, specs, timeout):
    from scripts.analysis.prepare_compiler_ast import prepare_record
    from scripts.data.collect_elsa143 import collect_sample
    from contract_evidence.compiler.compiler_ast import validate_artifact
    h = item['source_sha256']; directory = Path(archive)/'sources'/h
    directory.mkdir(parents=True, exist_ok=False)
    record = dict(id='external-native:'+h, filename=item['filename'], source=item['source'],
                  snapshot_id=h, dependencies=item['dependencies'], evidence=[], tool_runs=[])
    prepared = prepare_record(record, ROOT/'.local-runtime/solcx', directory/'compiler',
                              compiler=Path(item['compiler_path']), timeout=20)
    files = {record['filename']:dict(source=record['source'],snapshot_id=h), **{
        n:dict(source=s,snapshot_id=sha256(s)) for n,s in record['dependencies'].items()}}
    check = validate_artifact(prepared['compiler_ast'], files, record['filename'])
    if check['status'] != 'matched': raise ValueError('fresh original-source AST failed: '+str(check['reasons']))
    provenance = prepared['compiler_ast']['provenance']
    if (provenance['standard_input_sha256'] != item['input_sha256']
            or provenance['compiler']['sha256'] != item['compiler_sha256']):
        raise ValueError('fresh compiler changed original full input or executable')
    collected = collect_sample(prepared, directory/'native', specs, timeout,
                               compiler=Path(item['compiler_path']), target_categories=ALLOWED_SWC_IDS)
    binding = dict(source_sha256=h, split=item['split'], group_id=item['group_id'],
                   filename=item['filename'], compiler_input_sha256=item['input_sha256'],
                   compiler_cache_sha256=item['compiler_cache_sha256'],
                   dependency_hashes={n:sha256(s) for n,s in item['dependencies'].items()},
                   record_path=str(directory/'native'/'record.json'),
                   record_sha256=file_sha256(directory/'native'/'record.json'),
                   runs=[dict(tool=r['tool'], status=r['status'], executed=r.get('executed'), archive=r['archive']) for r in collected['tool_runs']])
    atomic_json(directory/'binding.json',binding)
    return binding


def main(argv=None):
    args = parser().parse_args(argv); validate_collection_budget(args)
    output, archive = Path(args.output).resolve(), Path(args.archive).resolve()
    if args.build_only:
        from contract_evidence.data.neural_native_supervision import build_native_corpus
        report = build_native_corpus(output, archive)
        print(json.dumps(report, allow_nan=False), flush=True); return 0
    allowlist = build_native_allowlist(args.data, root=ROOT)
    output.mkdir(parents=True, exist_ok=True); archive.mkdir(parents=True, exist_ok=True)
    allow_path, pre_path = output/'allowlist.json', archive/'preflight.json'
    if allow_path.exists():
        prior = json.loads(allow_path.read_text())
        if prior != allowlist: raise ValueError('immutable native source allowlist changed')
    else: atomic_json(allow_path, allowlist)
    if pre_path.exists():
        preflight = json.loads(pre_path.read_text())
        if preflight['allowlist_sha256'] != file_sha256(allow_path): raise ValueError('preflight allowlist binding changed')
    else:
        versions = tool_preflight(archive/'tool-versions')
        preflight = dict(schema='neural-native-preflight-v1', source_counts=allowlist['counts'],
            allowlist_sha256=file_sha256(allow_path), allowlist_integrity=allowlist['integrity_sha256'],
            tools=versions, max_tool_runs=542, workers=args.workers, timeout_seconds=args.timeout,
            model_calls=0, gpu_jobs=0, benchmark_rows_read=0, old_external_test_rows_read=0)
        atomic_json(pre_path,preflight)
    print(json.dumps(dict(stage='preflight', **{k:preflight[k] for k in ('source_counts','allowlist_sha256','max_tool_runs','workers','timeout_seconds')})), flush=True)
    if not args.collect: return 0
    if (archive/'collection-manifest.json').exists(): raise ValueError('collection already sealed')
    specs = tool_specs(ROOT, preflight['tools']); bindings, errors = [], []
    started = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(collect_one,item,archive,specs,args.timeout): item for item in allowlist['sources']}
        for future in as_completed(futures):
            item = futures[future]
            try: bindings.append(future.result())
            except Exception as error:
                errors.append(dict(source_sha256=item['source_sha256'],error=type(error).__name__+': '+str(error)))
            if (len(bindings)+len(errors)) % 10 == 0:
                print(json.dumps(dict(stage='collection',sources_finished=len(bindings),errors=len(errors),elapsed_seconds=time.time()-started)),flush=True)
    manifest = dict(schema='neural-native-collection-v1', allowlist_sha256=file_sha256(allow_path),
        preflight_sha256=file_sha256(pre_path), bindings=sorted(bindings,key=lambda b:b['source_sha256']), errors=errors,
        native_statuses=dict(Counter((r['tool']+':'+r['status']) for b in bindings for r in b['runs'])),
        actual_tool_runs=sum(len(b['runs']) for b in bindings), maximum_tool_runs=542,
        started_at=started, completed_at=time.time(), timeout_seconds=args.timeout, workers=args.workers,
        source_counts=allowlist['counts'], benchmark_rows_read=0, old_external_test_rows_read=0)
    manifest['integrity_sha256']=sha256(manifest)
    atomic_json(archive/'collection-manifest.json',manifest)
    print(json.dumps({k:v for k,v in manifest.items() if k not in ('bindings',)},allow_nan=False),flush=True)
    return 1 if errors else 0

if __name__ == '__main__': raise SystemExit(main())
