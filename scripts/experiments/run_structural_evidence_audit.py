#!/usr/bin/env python3
"""Source-only evidence overlays over an immutable, executable archived v3 run.

prepare -> generate -> freeze-policy -> finalize -> evaluate. All five arms use
identical source rules. Context adds no hypothesis, vote, route, or operation
anchor. Only evaluate accepts annotations, after independent source replay.
"""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import copy
import json
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.experiments import run_neural_recovery_ablation as recovery
from scripts.experiments.run_neural_candidate_ablation import read, write, seal_files, verify_seal
from contract_evidence.runtime.neural_anchor_inference import canonical, sha256, file_sha256
from contract_evidence.collection.structural_evidence import (
    build_structural_evidence, validate_structural_evidence, structural_policy_metadata)
from contract_evidence.evaluations.candidate_precision import audit_preserved_candidate_set
from contract_evidence.source.atomic_spans import policy_metadata

ARMS = ('native', 'sft_primary', 'sft_diverse', 'sft_paged', 'sft_recovery')
_HEX = re.compile(r'[0-9a-f]{64}\Z')
_ARCHIVED_GATE = r'''
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from scripts.experiments import run_neural_recovery_ablation as c
p = Path(sys.argv[2])
config = c._verify(p, queries=True, policy=True, outputs=True)
artifact = c.read_predictions(p, config)
parent = Path(config['parent_root'])
if c.previous.merge_artifacts(c.read(parent / 'merged/sft_paged.json'), artifact) != c.read(p / 'merged/sft_recovery.json'):
    raise ValueError('Archived recovery merged inventory differs from its parent and new wires')
print(json.dumps({key:config[key] for key in ('code_hashes','ids','arms','parent_root','parent_model_identity')}))
'''


def implementation_hashes():
    """Bind the old active closure and every new extraction/quality dependency."""
    result = recovery.implementation_hashes()
    result[str(Path(__file__).relative_to(ROOT))] = file_sha256(__file__)
    return dict(sorted(result.items()))


def metric_policies():
    return dict(
        atomic=dict(id='atomic-v1', **policy_metadata(), allowed_roles=[],
            unit='all mapped code tokens within unchanged atomic-statement-v1 union'),
        typed=dict(id='typed-structural-evidence-v1',
            allowed_roles=['function_signature','global_initializer','modifier_invocation'],
            unit='all mapped code tokens within atomic union plus source-validated typed evidence'),
        envelope=dict(id='diagnostic-evidence-envelope-v1',
            allowed_roles=['closing_delimiter_context','function_signature','global_initializer','modifier_invocation'],
            unit='all mapped code tokens within typed evidence plus validated diagnostic delimiters'))


def _paths(seal, expected):
    if not isinstance(seal.get('files'), dict) or set(seal['files']) != set(expected):
        raise ValueError('Incomplete or foreign sealed artifact inventory')
    return seal


def _seal(root, name, expected):
    return _paths(verify_seal(root, name), expected)


def _safe_path(name):
    return isinstance(name, str) and bool(name) and not Path(name).is_absolute() and '..' not in Path(name).parts


def _source_inventory(source):
    files = set()
    for path in source.rglob('*'):
        if not path.is_file(): continue
        if '__pycache__' in path.parts or path.suffix in {'.pyc','.pyo'}:
            raise ValueError('Unsealed executable bytecode in archived source: '+str(path))
        files.add(str(path.relative_to(source)))
    return files


def verify_parent(parent, *, expected_count=143):
    """Run only the closed archived implementation; never current v3 _verify."""
    parent = Path(parent).resolve(); source = parent/'frozen-source'
    snapshot = read(parent/'source-baseline-snapshot.json')
    config = read(parent/'config.json'); recovery.previous._ids(config, expected_count)
    files = snapshot.get('files')
    if (snapshot.get('schema') != 'executable-source-snapshot-v1'
            or snapshot.get('gate_module') != 'scripts.experiments.run_neural_recovery_ablation'
            or not isinstance(files,dict) or not files
            or snapshot.get('code_hashes') != config['code_hashes']
            or config.get('arms') != list(ARMS)):
        raise ValueError('Archived recovery source/configuration identity invalid')
    _seal(parent, 'source-baseline-seal.json', ['source-baseline-snapshot.json'] + ['frozen-source/'+p for p in files])
    actual = _source_inventory(source)
    if actual != set(files): raise ValueError('Archived recovery source is not a closed snapshot')
    for name,digest in files.items():
        if not _safe_path(name) or not isinstance(digest,str) or not _HEX.fullmatch(digest) or file_sha256(source/name) != digest:
            raise ValueError('Archived recovery source changed: '+str(name))
    if any(files.get(name) != digest for name,digest in config['code_hashes'].items()):
        raise ValueError('Archived active dependency inventory differs from configuration')
    if snapshot.get('outputs_seal_sha256') != file_sha256(parent/'outputs-seal.json'):
        raise ValueError('Archived source does not bind the recovery outputs seal')
    # -B only disables bytecode writes. It still loads planted caches, so
    # reject them in every archive that either isolated verifier will execute.
    _source_inventory(Path(config['parent_root'])/'frozen-source')
    gate = subprocess.run([sys.executable,'-I','-B','-c',_ARCHIVED_GATE,str(source),str(parent)],
        cwd=source,capture_output=True,text=True,timeout=120)
    if gate.returncode:
        raise ValueError('Archived recovery verifier rejected source/artifacts: '+gate.stderr[-4000:])
    if json.loads(gate.stdout) != {key:config[key] for key in ('code_hashes','ids','arms','parent_root','parent_model_identity')}:
        raise ValueError('Archived recovery verifier returned a different inventory')
    # Require the actual source/pool files in their owning old seals, not just a
    # seal file whose internal inventory could have been replaced by an empty one.
    older = Path(config['parent_root'])
    owners = [(parent, ['sft_recovery']), (older, list(ARMS[:-1]))]
    for owner,arms in owners:
        outputs = verify_seal(owner,'outputs-seal.json')['files']
        atomic = verify_seal(owner,'atomic-seal.json')['files']
        required = {f'pools/{a}/{i}.json' for a in arms for i in config['ids']}
        geometry = {f'atomic/{a}/{i}.json' for a in arms for i in config['ids']}
        if not required <= set(outputs) or not geometry <= set(outputs) or not geometry <= set(atomic):
            raise ValueError('Archived parent pool/atomic seal inventory incomplete')
    native = verify_seal(older,'native-seal.json')['files']
    if not {f'{folder}/{i}.json' for folder in ('inputs','native') for i in config['ids']} <= set(native):
        raise ValueError('Archived source/native inventory incomplete')
    return config


def _parent_references(parent, config):
    older = Path(config['parent_root'])
    common = ['config.json','native-seal.json','queries-seal.json','policy-seal.json','outputs-seal.json','atomic-seal.json','policy.json']
    paths = [parent/name for name in common+['source-baseline-snapshot.json','source-baseline-seal.json',
        'merged/sft_recovery.json','predictions/recovery/seal.json']]
    paths += [older/name for name in common+['first-ablation-source-snapshot.json','first-ablation-source-seal.json']]
    arm_roots = {a:str(parent if a=='sft_recovery' else older) for a in ARMS}
    for identifier in config['ids']:
        paths += [older/f'{folder}/{identifier}.json' for folder in ('inputs','native')]
        for arm in ARMS:
            owner = Path(arm_roots[arm])
            paths += [owner/f'{folder}/{arm}/{identifier}.json' for folder in ('pools','atomic')]
    return dict(parent_root=str(parent), source_root=str(older), arm_roots=arm_roots,
        files={str(p):file_sha256(p) for p in sorted(set(paths))}, ids=config['ids'],
        archived_source_dependency_count=len(config['code_hashes']))


def prepare(parent, output, *, expected_count=143):
    parent,root = Path(parent).resolve(),Path(output).resolve()
    if root.exists(): raise FileExistsError('Immutable structural audit root already exists: '+str(root))
    before = implementation_hashes(); original = verify_parent(parent,expected_count=expected_count)
    for name in ('contract_evidence/runtime/neural_proposal_inference.py',
                 'contract_evidence/runtime/neural_anchor_inference.py','contract_evidence/learning/neural_anchor_schema.py'):
        if before.get(name) != original['code_hashes'].get(name):
            raise ValueError('Structural audit changed frozen model runtime/schema: '+name)
    references = _parent_references(parent,original)
    config = dict(schema='structural-evidence-audit-v1', ids=original['ids'], arms=list(ARMS), expected_count=expected_count,
        parent_root=str(parent), source_root=references['source_root'], arm_roots=references['arm_roots'],
        parent_model_identity=original['parent_model_identity'], parent_policy_sha256=file_sha256(parent/'policy.json'),
        code_hashes=before, metric_policies=metric_policies(), extraction_policy=structural_policy_metadata(),
        created_at=time.time(), new_hypotheses=0, benchmark_annotations_opened=False,
        purpose='source-verified context evidence; unchanged candidate claims and atomic operation ranges')
    if implementation_hashes() != before: raise ValueError('Implementation changed during prepare')
    root.mkdir(parents=True,exist_ok=False)
    write(root/'config.json',config); write(root/'parent-references.json',references)
    seal_files(root,'native-seal.json',['config.json','parent-references.json'])
    return dict(root=str(root),records=len(config['ids']),arms=config['arms'],parent_root=str(parent))


def generated_paths(config):
    return ['native-seal.json','generation-summary.json'] + [f'overlays/{arm}/{identifier}.json' for arm in config['arms'] for identifier in config['ids']]


def _verify(root, *, overlays=False, policy=False, outputs=False):
    root = Path(root); _seal(root,'native-seal.json',['config.json','parent-references.json'])
    config = read(root/'config.json')
    if implementation_hashes() != config['code_hashes']: raise ValueError('Sealed structural implementation changed')
    if (config.get('schema') != 'structural-evidence-audit-v1' or config.get('arms') != list(ARMS)
            or config.get('metric_policies') != metric_policies() or config.get('extraction_policy') != structural_policy_metadata()
            or config.get('new_hypotheses') != 0 or config.get('benchmark_annotations_opened') is not False):
        raise ValueError('Structural policy/claim boundary changed')
    original = verify_parent(config['parent_root'],expected_count=config['expected_count'])
    references = _parent_references(Path(config['parent_root']),original)
    if (read(root/'parent-references.json') != references or config['source_root'] != references['source_root']
            or config['arm_roots'] != references['arm_roots'] or config['ids'] != references['ids']
            or config['parent_model_identity'] != original['parent_model_identity']
            or config['parent_policy_sha256'] != file_sha256(Path(config['parent_root'])/'policy.json')):
        raise ValueError('Immutable parent source/pool/model references changed')
    if overlays: _seal(root,'overlays-seal.json',generated_paths(config))
    if policy:
        _seal(root,'policy-seal.json',['native-seal.json','policy.json','policy-provenance.json'])
        validate_policy(root,read(root/'policy.json'),config=config)
    if outputs:
        _seal(root,'source-seal.json',['native-seal.json','overlays-seal.json','policy-seal.json','source-provenance.json'])
        _seal(root,'identity-seal.json',['source-seal.json','identity-audit.json'])
        _seal(root,'geometry-seal.json',['source-seal.json','identity-seal.json']+_geometry_paths(config))
        _seal(root,'outputs-seal.json',['source-seal.json','identity-seal.json','geometry-seal.json','candidate-summary.json'])
    return config


def case_inputs(root, identifier, arm, config=None):
    """Read source-only arguments from the explicit owning parent inventories.

    Public callers verify the stage once before dispatching pure case helpers.
    No model, evaluation output, annotation, or miss-attribution artifact enters.
    """
    config = read(Path(root)/'config.json') if config is None else config
    if identifier not in config['ids'] or arm not in config['arms']: raise ValueError('Unknown case or arm')
    source = Path(config['source_root']); owner = Path(config['arm_roots'][arm])
    wrapper = read(owner/f'pools/{arm}/{identifier}.json')
    atomic = read(owner/f'atomic/{arm}/{identifier}.json')
    if atomic != wrapper['atomic']: raise ValueError('Parent raw atomic geometry differs from pool wrapper')
    record,native = read(source/f'inputs/{identifier}.json'),read(source/f'native/{identifier}.json')
    if record.get('id') != identifier: raise ValueError('Unknown source record identity')
    return record,native,wrapper['pool'],atomic


def _case_counts(pool, overlay):
    return dict(entries=len(pool['entries']), signals=len(pool.get('signals',[])),
        neural_hypotheses=sum(len(e.get('neural_hypotheses',[])) for e in pool['entries']),
        context_items=len(overlay['items']), roles=dict(sorted(Counter(i['role'] for i in overlay['items']).items())),
        new_hypotheses=0, candidates_preserved=True, numeric_precision_certified=False)


def generate_case(record, native, pool, atomic):
    """Pure source derivation, suitable for eight independent CPU workers."""
    before = copy.deepcopy(pool); inputs = sha256(dict(record=record,native=native,pool=pool,atomic=atomic))
    overlay = build_structural_evidence(record,native,pool,atomic)
    validation = validate_structural_evidence(record,native,pool,atomic,overlay)
    preserved = audit_preserved_candidate_set(before,pool)
    if (not validation['valid'] or not preserved['valid']
            or validation['ranges']['atomic'] != atomic['spans']
            or inputs != sha256(dict(record=record,native=native,pool=pool,atomic=atomic))):
        raise ValueError('Source overlay invalid or changed frozen inputs: '+canonical(validation['issues']))
    return dict(schema='structural-evidence-case-v1',inputs_sha256=inputs,
        overlay=overlay,validation=validation,counts=_case_counts(pool,overlay))


def _generate_job(job):
    root,identifier,arm,config = job
    return identifier,arm,generate_case(*case_inputs(root,identifier,arm,config=config))


def _summary(rows):
    totals = {}
    for arm in ARMS:
        selected = [row['counts'] for row in rows if row['arm']==arm]
        roles = Counter()
        for row in selected: roles.update(row['roles'])
        totals[arm] = dict(records=len(selected),entries=sum(r['entries'] for r in selected),
            signals=sum(r['signals'] for r in selected), neural_hypotheses=sum(r['neural_hypotheses'] for r in selected),
            context_items=sum(r['context_items'] for r in selected),roles=dict(sorted(roles.items())),
            new_hypotheses=0,all_candidates_preserved=True)
    return dict(schema='structural-evidence-counts-v1',cases=len(rows),per_arm=totals,per_case=rows,
        numeric_precision_certified=False,benchmark_annotations_opened=False,new_hypotheses=0,
        interpretation='source-supported evidence counts, separate from candidate recall and numerical precision')


def generate(root, *, workers=8):
    root = Path(root); config = _verify(root)
    if type(workers) is not int or workers < 1: raise ValueError('workers must be positive')
    jobs = [(str(root),identifier,arm,config) for arm in config['arms'] for identifier in config['ids']]
    rows = []
    executor = ProcessPoolExecutor(max_workers=workers) if workers>1 else None
    try:
        outputs = executor.map(_generate_job,jobs) if executor else map(_generate_job,jobs)
        for identifier,arm,result in outputs:
            write(root/f'overlays/{arm}/{identifier}.json',result)
            rows.append(dict(id=identifier,arm=arm,counts=result['counts']))
    finally:
        if executor: executor.shutdown(wait=True,cancel_futures=True)
    write(root/'generation-summary.json',_summary(rows))
    _verify(root); seal_files(root,'overlays-seal.json',generated_paths(config))
    return dict(records=len(config['ids']),cases=len(rows),arms=config['arms'],sealed=True)


def _file_binding(path, digest):
    if not isinstance(path,str) or not path or not isinstance(digest,str) or not _HEX.fullmatch(digest) or file_sha256(path)!=digest:
        raise ValueError('External validation artifact/hash changed: '+str(path))


def validate_policy(root, policy, *, config=None):
    config = read(Path(root)/'config.json') if config is None else config
    if (not isinstance(policy,dict) or policy.get('schema') != 'structural-evidence-policy-v1'
            or policy.get('benchmark_annotations_opened') is not False
            or policy.get('metric_policies') != metric_policies()
            or policy.get('parent_policy_sha256') != config['parent_policy_sha256']
            or recovery.previous._immutable(policy.get('model_identity')) != recovery.previous._immutable(config['parent_model_identity'])):
        raise ValueError('Structural policy must retain model, parent and separate metric roles')
    evidence = policy.get('external_validation')
    if (not isinstance(evidence,dict) or evidence.get('external_validation') is not True
            or evidence.get('benchmark_annotations_opened') is not False
            or evidence.get('code_hashes') != config['code_hashes']):
        raise ValueError('Complete source-only external validation/code bindings required')
    for location,key in (('data_manifest_path','data_sha256'),('output_path','outputs_sha256')):
        _file_binding(evidence.get(location),evidence.get(key))
    for path,digest in evidence['code_hashes'].items(): _file_binding(str(ROOT/path),digest)
    data = read(evidence['data_manifest_path']); guard_path = Path(evidence['output_path']); guard = read(guard_path)
    if (not isinstance(data,dict) or data.get('selection_data_role') != 'external_validation'
            or data.get('benchmark_annotations_opened') is not False):
        raise ValueError('External controls must declare source-only non-benchmark scope')
    if (not isinstance(guard,dict) or guard.get('schema') != 'structural-evidence-external-guard-v1'
            or guard.get('complete') is not True or guard.get('external_validation') is not True
            or guard.get('benchmark_annotations_opened') is not False
            or guard.get('data_manifest_path') != evidence['data_manifest_path'] or guard.get('data_sha256') != evidence['data_sha256']
            or guard.get('active_code_hashes') != config['code_hashes']
            or type(guard.get('case_count')) is not int or guard['case_count']<5
            or guard.get('all_source_valid') is not True or guard.get('all_candidates_preserved') is not True
            or guard.get('numeric_precision_certified') is not False
            or type(guard.get('new_hypotheses')) is not int or guard['new_hypotheses'] != 0
            or guard.get('parent_policy_sha256') != config['parent_policy_sha256']
            or recovery.previous._immutable(guard.get('model_identity')) != recovery.previous._immutable(config['parent_model_identity'])):
        raise ValueError('Incomplete external structural source/preservation/model guard')
    artifacts = guard.get('artifacts')
    if not isinstance(artifacts,dict) or not artifacts: raise ValueError('External controls require bound actual artifacts')
    for path,digest in artifacts.items():
        if not isinstance(path,str) or not path: raise ValueError('Invalid external artifact path')
        _file_binding(str(guard_path.parent/path),digest)
    return copy.deepcopy(policy)


def freeze_policy(root, policy_path):
    root = Path(root); config = _verify(root)
    policy = validate_policy(root,read(policy_path),config=config)
    write(root/'policy.json',policy)
    write(root/'policy-provenance.json',dict(input_sha256=file_sha256(policy_path), code_hashes=config['code_hashes'],
        parent_policy_sha256=config['parent_policy_sha256'],benchmark_annotations_opened=False))
    seal_files(root,'policy-seal.json',['native-seal.json','policy.json','policy-provenance.json'])
    return dict(sealed=True,new_hypotheses=0,numeric_precision_certified=False)


def _geometry_paths(config):
    return [f'geometry/{arm}/{identifier}.json' for arm in config['arms'] for identifier in config['ids']]


def _replay_job(job):
    """Independently reconstruct one source-only case; no annotations or writes."""
    root,identifier,arm,config,geometry = job; root=Path(root)
    record,native,pool,atomic = case_inputs(root,identifier,arm,config=config)
    value = read(root/f'overlays/{arm}/{identifier}.json')
    result = validate_structural_evidence(record,native,pool,atomic,value.get('overlay'))
    if not result['valid'] or result['ranges'].get('atomic') != atomic['spans']:
        raise ValueError('Independent source replay rejected '+arm+'/'+identifier+': '+canonical(result['issues']))
    counts = _case_counts(pool,value['overlay'])
    expected = dict(schema='structural-evidence-case-v1',inputs_sha256=sha256(dict(record=record,native=native,pool=pool,atomic=atomic)),
        overlay=value['overlay'],validation=result,counts=counts)
    if value != expected: raise ValueError('Overlay validation, counts or input identity changed: '+arm+'/'+identifier)
    path=f'geometry/{arm}/{identifier}.json'
    if geometry and read(root/path) != result['ranges']: raise ValueError('Sealed evidence geometry differs from source replay')
    row=dict(id=identifier,arm=arm,counts=counts)
    audit = audit_preserved_candidate_set(pool,pool)
    if not audit['valid']: raise ValueError('Frozen candidate claim inventory invalid')
    identity=dict(id=identifier,arm=arm,pool_parent=str(Path(config['arm_roots'][arm])/f'pools/{arm}/{identifier}.json'),
        atomic_sha256=sha256(atomic),raw_atomic_geometry_unchanged=True,**audit)
    source=dict(id=identifier,arm=arm,inputs_sha256=expected['inputs_sha256'],
        source_identities=value['overlay']['source_identities'],overlay_sha256=file_sha256(root/f'overlays/{arm}/{identifier}.json'))
    return row,identity,source,path,result['ranges']


def _replay_cases(root, config, *, geometry=False, workers=8):
    if type(workers) is not int or workers<1: raise ValueError('workers must be positive')
    rows,identities,sources,ranges = [],[],[],{}
    jobs=[(str(root),identifier,arm,config,geometry) for arm in config['arms'] for identifier in config['ids']]
    executor=ProcessPoolExecutor(max_workers=workers) if workers>1 else None
    try:
        outputs=executor.map(_replay_job,jobs) if executor else map(_replay_job,jobs)
        # executor.map retains the frozen arm/record order regardless of finish order.
        for row,identity,source,path,geometry_value in outputs:
            rows.append(row); identities.append(identity); sources.append(source); ranges[path]=geometry_value
    finally:
        if executor: executor.shutdown(wait=True,cancel_futures=True)
    summary=_summary(rows)
    if read(root/'generation-summary.json') != summary: raise ValueError('Generated inventory does not match all five arms')
    identity=dict(schema='structural-evidence-identity-v1',all_candidates_preserved=True,new_hypotheses=0,
        numeric_precision_certified=False,per_case=identities)
    source=dict(schema='structural-evidence-source-provenance-v1',code_hashes=config['code_hashes'],
        parent_references_sha256=file_sha256(root/'parent-references.json'),metric_policies=metric_policies(),
        benchmark_annotations_opened=False,all_source_valid=True,per_case=sources)
    return summary,identity,source,ranges


def finalize(root, *, workers=8):
    root = Path(root); config = _verify(root,overlays=True,policy=True)
    summary,identity,source,ranges = _replay_cases(root,config,workers=workers)
    _verify(root,overlays=True,policy=True)
    write(root/'source-provenance.json',source); write(root/'identity-audit.json',identity)
    write(root/'candidate-summary.json',summary)
    for path,value in ranges.items(): write(root/path,value)
    seal_files(root,'source-seal.json',['native-seal.json','overlays-seal.json','policy-seal.json','source-provenance.json'])
    seal_files(root,'identity-seal.json',['source-seal.json','identity-audit.json'])
    seal_files(root,'geometry-seal.json',['source-seal.json','identity-seal.json']+_geometry_paths(config))
    seal_files(root,'outputs-seal.json',['source-seal.json','identity-seal.json','geometry-seal.json','candidate-summary.json'])
    return dict(records=len(config['ids']),cases=len(config['ids'])*len(config['arms']),arms=config['arms'],sealed=True,new_hypotheses=0)


def validate(root, *, workers=8):
    """Verify every seal and reconstruct all geometry before label access."""
    root=Path(root); config=_verify(root,overlays=True,policy=True,outputs=True)
    summary,identity,source,_ = _replay_cases(root,config,geometry=True,workers=workers)
    for path,expected in (('candidate-summary.json',summary),('identity-audit.json',identity),('source-provenance.json',source)):
        if read(root/path) != expected: raise ValueError('Sealed source/identity audit differs from independent replay: '+path)
    _verify(root,overlays=True,policy=True,outputs=True)
    return dict(valid=True,records=len(config['ids']),cases=summary['cases'],all_candidates_preserved=True,
        numeric_precision_certified=False,new_hypotheses=0)


def evaluate(root, annotations, *, expected_mapped=221, expected_unmapped=1, workers=8):
    from contract_evidence.evaluations.alignment_validation import _annotation, _contains_tokens
    root=Path(root); validate(root,workers=workers); config=read(root/'config.json')
    # This is the sole annotation read, after all arms have sealed source,
    # complete candidate identity, and independently reconstructed geometry.
    labels=read(annotations); lookup={row['id']:row for row in labels.get('records',[])}
    if len(lookup)!=len(labels.get('records',[])): raise ValueError('Duplicate annotation record IDs')
    counts={a:Counter(mapped_sites=0,unmapped_sites=0,atomic_covered=0,typed_evidence_covered=0,diagnostic_envelope_covered=0) for a in config['arms']}
    records=[]
    for identifier in config['ids']:
        record=read(Path(config['source_root'])/f'inputs/{identifier}.json')
        annotation=_annotation(record,lookup.get(identifier)); sites=[]
        ranges={a:read(root/f'geometry/{a}/{identifier}.json') for a in config['arms']}
        for site in annotation['sites']:
            coverage={}
            for arm,geometry in ranges.items():
                values={key:_contains_tokens(geometry[key],site['ranges'],record.get('filename','contract.sol')) for key in ('atomic','typed','envelope')}
                if values['atomic'] and not values['typed'] or values['typed'] and not values['envelope']:
                    raise ValueError('Evidence unions lost historical atomic geometry')
                counts[arm]['mapped_sites']+=bool(site['ranges']); counts[arm]['unmapped_sites']+=not bool(site['ranges'])
                counts[arm]['atomic_covered']+=values['atomic']; counts[arm]['typed_evidence_covered']+=values['typed']; counts[arm]['diagnostic_envelope_covered']+=values['envelope']
                coverage[arm]=values
            sites.append(dict(raw_line=site['raw_line'],mapped=bool(site['ranges']),coverage=coverage))
        records.append(dict(id=identifier,status=annotation['status'],sites=sites,raw_sources=annotation['raw_sources']))
    if any(c['mapped_sites']!=expected_mapped or c['unmapped_sites']!=expected_unmapped for c in counts.values()):
        raise ValueError('Fixed annotation denominator changed')
    result=dict(schema='structural-evidence-coverage-v1',metric_policies=metric_policies(),per_arm={a:dict(c) for a,c in counts.items()},
        records=records,annotation_manifest_sha256=file_sha256(annotations),outputs_seal_sha256=file_sha256(root/'outputs-seal.json'),
        parent_root=config['parent_root'],new_hypotheses=0,all_candidates_preserved=True,
        precision=dict(available=False,precision=None,numeric_precision_certified=False,
            reason='Complete independent TP/FP judgments unavailable; unannotated candidates remain unknown'),
        interpretation='Evidence/location support only; structural parentage is not a vulnerability verdict or causal edge; historical atomic metric unchanged')
    _verify(root,overlays=True,policy=True,outputs=True); write(root/'evaluation.json',result)
    return result


def parser():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='stage',required=True)
    child=sub.add_parser('prepare'); child.add_argument('--parent',required=True); child.add_argument('--output',required=True); child.add_argument('--expected-count',type=int,default=143)
    for name in ('generate','finalize','validate'):
        child=sub.add_parser(name); child.add_argument('--root',required=True)
        child.add_argument('--workers',type=int,default=8)
    child=sub.add_parser('freeze-policy'); child.add_argument('--root',required=True); child.add_argument('--policy',required=True)
    child=sub.add_parser('evaluate'); child.add_argument('--root',required=True); child.add_argument('--annotations',required=True)
    child.add_argument('--expected-mapped',type=int,default=221); child.add_argument('--expected-unmapped',type=int,default=1); child.add_argument('--workers',type=int,default=8)
    return p


def main(argv=None):
    args=parser().parse_args(argv)
    if args.stage=='prepare': result=prepare(args.parent,args.output,expected_count=args.expected_count)
    elif args.stage=='generate': result=generate(args.root,workers=args.workers)
    elif args.stage=='freeze-policy': result=freeze_policy(args.root,args.policy)
    elif args.stage=='finalize': result=finalize(args.root,workers=args.workers)
    elif args.stage=='validate': result=validate(args.root,workers=args.workers)
    else: result=evaluate(args.root,args.annotations,expected_mapped=args.expected_mapped,expected_unmapped=args.expected_unmapped,workers=args.workers)
    print(canonical(result),flush=True)


if __name__=='__main__': main()
