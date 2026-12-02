#!/usr/bin/env python3
"""Add source-owned recovery hypotheses to an immutable archived parent run.

The archived parent verifier owns the parent dependency closure. Current code
owns only newly prepared recovery queries and additive pools. Annotation files
are opened only by the explicit evaluate stage after all output seals pass.
"""
import argparse
from collections import Counter
import copy
import json
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.experiments import run_neural_recall_ablation as previous
from scripts.experiments.run_neural_candidate_ablation import read, write, seal_files, verify_seal
from contract_evidence.runtime.neural_anchor_inference import canonical, sha256, file_sha256

NEW_ARM = 'sft_recovery'
_ARCHIVED_GATE = r'''
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from scripts.experiments import run_neural_recall_ablation as c
p = Path(sys.argv[2])
config = c._verify(p, queries=True, policy=True, outputs=True)
artifacts = {arm: c._read_prediction(p, arm) for arm in ('sft_primary',) + c.INFERENCE_ARMS}
if c.merge_artifacts(artifacts['sft_diverse'], artifacts['sft_pages']) != c.read(p / 'merged/sft_paged.json'):
    raise ValueError('Parent merged proposal inventory differs from its disjoint inventories')
print(json.dumps(dict(code_hashes=config['code_hashes'], ids=config['ids'], arms=config['arms'])))
'''


def implementation_hashes():
    result = previous.implementation_hashes()
    result[str(Path(__file__).relative_to(ROOT))] = file_sha256(__file__)
    return dict(sorted(result.items()))


def verify_parent(parent, *, expected_count=143):
    """Verify closed archived source and all parent seals without reading scores."""
    parent = Path(parent).resolve(); source = parent / 'frozen-source'
    seal = verify_seal(parent, 'first-ablation-source-seal.json')
    snapshot = read(parent / 'first-ablation-source-snapshot.json')
    config = read(parent / 'config.json'); previous._ids(config, expected_count)
    files = snapshot.get('files')
    if not isinstance(files, dict) or snapshot.get('code_hashes') != config['code_hashes']:
        raise ValueError('Archived parent code manifest differs from parent configuration')
    expected_paths = {'first-ablation-source-snapshot.json'} | {'frozen-source/' + p for p in files}
    if set(seal['files']) != expected_paths:
        raise ValueError('Archived parent source seal inventory is incomplete')
    actual_paths = {str(p.relative_to(source)) for p in source.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
    if actual_paths != set(files):
        raise ValueError('Archived parent source is not a closed snapshot')
    for name, digest in config['code_hashes'].items():
        if (not isinstance(name, str) or Path(name).is_absolute() or '..' in Path(name).parts
                or files.get(name) != digest or file_sha256(source / name) != digest):
            raise ValueError('Archived parent dependency changed: ' + str(name))
    gate = subprocess.run([sys.executable, '-I', '-B', '-c', _ARCHIVED_GATE, str(source), str(parent)],
        cwd=source, capture_output=True, text=True, timeout=60)
    if gate.returncode:
        raise ValueError('Archived parent verifier rejected source or artifacts: ' + gate.stderr[-4000:])
    checked = json.loads(gate.stdout)
    if checked != {key: config[key] for key in ('code_hashes', 'ids', 'arms')}:
        raise ValueError('Archived parent verifier returned a different inventory')
    return config


def _parent_references(parent, config):
    names = ['config.json', 'first-ablation-source-seal.json', 'first-ablation-source-snapshot.json',
        'native-seal.json', 'queries-seal.json', 'policy-seal.json', 'outputs-seal.json', 'atomic-seal.json',
        'queries.json', 'query-membership.json', 'target-groups.json', 'merged/sft_paged.json', 'policy.json']
    names += [f'predictions/{a}/seal.json' for a in ('sft_primary',) + previous.INFERENCE_ARMS]
    return dict(parent_root=str(parent), files={name: file_sha256(parent / name) for name in names},
        parent_arms=config['arms'], ids=config['ids'], source_dependency_count=len(config['code_hashes']))


def prepare(parent, output, *, expected_count=143, recovery_options=None):
    parent, root = Path(parent).resolve(), Path(output).resolve()
    if root.exists(): raise FileExistsError('Immutable recovery root already exists: ' + str(root))
    from contract_evidence.collection.neural_recovery_queries import _options
    before = implementation_hashes(); parent_config = verify_parent(parent, expected_count=expected_count)
    recovery_options = _options(recovery_options)
    config = dict(schema='neural-recovery-ablation-v1', ids=parent_config['ids'], expected_count=expected_count,
        parent_root=str(parent), parent_arms=parent_config['arms'], arms=parent_config['arms'] + [NEW_ARM],
        parent_model_identity=parent_config['original_model_identity'],
        query_options=parent_config['query_options'], paging_options=parent_config['paging_options'],
        recovery_options=recovery_options, code_hashes=before,
        parent_policy_sha256=file_sha256(parent / 'policy.json'), created_at=time.time(),
        purpose='additional bounded neural hypotheses; parent artifacts retained by immutable reference')
    root.mkdir(parents=True, exist_ok=False)
    write(root / 'config.json', config); write(root / 'parent-references.json', _parent_references(parent, parent_config))
    if implementation_hashes() != before: raise ValueError('Recovery implementation changed during prepare')
    seal_files(root, 'native-seal.json', ['config.json', 'parent-references.json'])
    return dict(root=str(root), records=len(config['ids']), parent_root=str(parent))


def _verify(root, *, queries=False, policy=False, outputs=False):
    root = Path(root); verify_seal(root, 'native-seal.json'); config = read(root / 'config.json')
    if implementation_hashes() != config['code_hashes']: raise ValueError('Sealed recovery implementation changed')
    parent = Path(config['parent_root']); parent_config = verify_parent(parent, expected_count=config['expected_count'])
    if read(root / 'parent-references.json') != _parent_references(parent, parent_config):
        raise ValueError('Immutable parent references changed')
    if queries: verify_seal(root, 'queries-seal.json')
    if policy:
        verify_seal(root, 'policy-seal.json'); validate_policy(root, read(root / 'policy.json'), config=config)
    if outputs:
        verify_seal(root, 'predictions/recovery/seal.json'); verify_seal(root, 'outputs-seal.json'); verify_seal(root, 'atomic-seal.json')
    return config


def case_inputs(root, identifier, *, config=None, parent_signals=None):
    """Source-only arguments for pure helpers; caller verifies the stage first."""
    root = Path(root); config = read(root / 'config.json') if config is None else config
    if identifier not in config['ids']: raise ValueError('Unknown record ID')
    parent = Path(config['parent_root'])
    if parent_signals is None:
        members = read(parent / 'query-membership.json')
        parent_signals = [p for p in read(parent / 'merged/sft_paged.json')['predictions'] if members[p['query_id']] == identifier]
    wrapper = read(parent / f'pools/sft_paged/{identifier}.json')
    context = dict(parent_queries=read(parent / f'queries/{identifier}.json')['queries'],
        parent_target_groups=read(parent / f'target-groups/{identifier}.json'), parent_signals=parent_signals,
        parent_pool=wrapper['pool'], parent_atomic=wrapper['atomic'])
    return read(parent / f'inputs/{identifier}.json'), read(parent / f'native/{identifier}.json'), context


def prepare_case_queries(record, native, context, *, query_options, paging_options, recovery_options=None):
    from contract_evidence.collection.neural_recovery_queries import build_neural_recovery_queries
    from contract_evidence.collection.neural_target_groups import build_neural_target_sidecar
    built = build_neural_recovery_queries(record, native, **context, query_options=query_options,
        paging_options=paging_options, recovery_options=recovery_options)
    if built['queries'][:len(context['parent_queries'])] != context['parent_queries']:
        raise ValueError('Recovery changed parent queries')
    return dict(built=built, target_groups=build_neural_target_sidecar(record, native, built['queries']))


def prepare_queries(root):
    root = Path(root); config = _verify(root); parent = Path(config['parent_root'])
    parent_queries = read(parent / 'queries.json'); parent_ids = {q['id'] for q in parent_queries}
    members = read(parent / 'query-membership.json'); new_queries, entries, audits, paths = [], {}, {}, []
    parent_wires = read(parent / 'merged/sft_paged.json')['predictions']
    signals = {i: [] for i in config['ids']}
    for wire in parent_wires: signals[members[wire['query_id']]].append(wire)
    for identifier in config['ids']:
        record, native, context = case_inputs(root, identifier, config=config, parent_signals=signals[identifier])
        result = prepare_case_queries(record, native, context, query_options=config['query_options'],
            paging_options=config['paging_options'], recovery_options=config['recovery_options'])
        entries.update(result['target_groups']['queries']); audits[identifier] = result['target_groups']['audit']
        for query in result['built']['queries'][len(context['parent_queries']):]:
            if query['id'] in members: raise ValueError('Recovery query ID collides with parent or another record')
            new_queries.append(query); members[query['id']] = identifier
        for folder, value in (('queries', result['built']), ('target-groups', result['target_groups'])):
            path = f'{folder}/{identifier}.json'; write(root / path, value); paths.append(path)
    all_queries = parent_queries + new_queries
    if len({q['id'] for q in all_queries}) != len(all_queries) or not parent_ids <= set(entries):
        raise ValueError('Incomplete combined query/sidecar inventory')
    groups = dict(schema='neural-target-sidecar-v1', queries=entries, audit=dict(records=audits)); groups['integrity_sha256'] = sha256(groups)
    for path, value in (('queries.json', all_queries), ('new-queries.json', new_queries), ('query-membership.json', members),
            ('target-groups.json', groups), ('query-subsets.json', dict(parent=[q['id'] for q in parent_queries], recovery=[q['id'] for q in new_queries]))):
        write(root / path, value); paths.append(path)
    _verify(root); seal_files(root, 'queries-seal.json', paths + ['native-seal.json'])
    return dict(records=len(config['ids']), parent_queries=len(parent_queries), new_queries=len(new_queries), queries=len(all_queries))


def validate_policy(root, policy, *, config=None):
    root = Path(root); config = read(root / 'config.json') if config is None else config
    parent_policy = read(Path(config['parent_root']) / 'policy.json')
    if (policy.get('schema') != 'neural-recovery-policy-v1' or policy.get('max_new_proposals') != 3
            or type(policy.get('max_new_proposals')) is not int or parent_policy['max_new_proposals'] != 3
            or policy.get('parent_policy_sha256') != config['parent_policy_sha256']
            or previous._immutable(policy['model_identity']) != previous._immutable(config['parent_model_identity'])):
        raise ValueError('Recovery must retain the externally selected parent model and budget three')
    evidence = policy.get('recovery_external_validation')
    if (not isinstance(evidence, dict) or evidence.get('external_validation') is not True
            or evidence.get('benchmark_annotations_opened') is not False or not isinstance(evidence.get('code_hashes'), dict)):
        raise ValueError('Separate external recovery validation evidence required')
    for location, key in (('data_manifest_path', 'data_sha256'), ('output_path', 'outputs_sha256')):
        digest = evidence.get(key); path = evidence.get(location)
        if not isinstance(path, str) or not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest) or file_sha256(path) != digest:
            raise ValueError('External recovery validation evidence changed: ' + location)
    required_code = {'contract_evidence/collection/neural_recovery_queries.py',
        'contract_evidence/collection/neural_candidates.py', 'contract_evidence/runtime/neural_proposal_inference.py'}
    if not required_code <= set(evidence['code_hashes']): raise ValueError('External recovery active code bindings required')
    for path, digest in evidence['code_hashes'].items():
        if file_sha256(ROOT / path) != digest: raise ValueError('External recovery implementation changed: ' + path)
    data = read(evidence['data_manifest_path'])
    if (not isinstance(data, dict) or data.get('selection_data_role') != 'external_validation'
            or data.get('benchmark_annotations_opened') is not False):
        raise ValueError('Recovery validation inputs must declare external-only source scope')
    guard_path = Path(evidence['output_path']); guard = read(guard_path)
    if (not isinstance(guard, dict) or guard.get('schema') != 'neural-recovery-external-validation-v1'
            or guard.get('complete') is not True or guard.get('benchmark_annotations_opened') is not False
            or not isinstance(guard.get('parent_inventory'), dict) or guard['parent_inventory'].get('valid') is not True
            or not isinstance(guard.get('recovery_inventory'), dict) or guard['recovery_inventory'].get('valid') is not True
            or type(guard.get('new_queries')) is not int or guard['new_queries'] < 1
            or type(guard.get('max_new_proposals')) is not int or guard['max_new_proposals'] != 3
            or guard.get('recovery_options') != config['recovery_options']
            or guard.get('inputs_sha256') != evidence['data_sha256']):
        raise ValueError('Incomplete or incompatible external recovery model guard')
    if previous._immutable(guard.get('model_identity')) != previous._immutable(config['parent_model_identity']):
        raise ValueError('External recovery guard model differs from parent')
    artifacts = guard.get('artifacts')
    if not isinstance(artifacts, dict) or len(artifacts) < 2:
        raise ValueError('External parent and recovery model artifacts must be bound')
    for path, digest in artifacts.items():
        if (not isinstance(path, str) or not path or not isinstance(digest, str)
                or not re.fullmatch('[0-9a-f]{64}', digest) or file_sha256(guard_path.parent / path) != digest):
            raise ValueError('External recovery model artifact changed: ' + str(path))
    # Runtime and pair schema must remain the exact parent model interface.
    parent_code = read(Path(config['parent_root']) / 'config.json')['code_hashes']
    for path in ('contract_evidence/runtime/neural_proposal_inference.py', 'contract_evidence/runtime/neural_anchor_inference.py',
            'contract_evidence/learning/neural_anchor_schema.py'):
        if config['code_hashes'].get(path) != parent_code.get(path): raise ValueError('Recovery changed parent runtime/schema')
    return copy.deepcopy(policy)


def freeze_policy(root, policy_path):
    root = Path(root); config = _verify(root, queries=True)
    policy = validate_policy(root, read(policy_path), config=config)
    write(root / 'policy.json', policy)
    write(root / 'policy-provenance.json', dict(input_sha256=file_sha256(policy_path), code_hashes=config['code_hashes'],
        queries_sha256=file_sha256(root / 'queries.json'), parent_policy_sha256=config['parent_policy_sha256']))
    seal_files(root, 'policy-seal.json', ['policy.json', 'policy-provenance.json', 'native-seal.json', 'queries-seal.json'])
    return dict(max_new_proposals=3, sealed=True)


def _validate_predictions(root, artifact, config):
    from contract_evidence.runtime.neural_proposal_inference import validate_proposal_inventory
    audit = validate_proposal_inventory(read(root / 'new-queries.json'), artifact,
        target_groups=read(root / 'target-groups.json'), max_new_proposals=3)
    if (not audit['valid'] or any(previous._immutable(p['model_identity']) != previous._immutable(config['parent_model_identity']) for p in artifact['predictions'])):
        raise ValueError('Recovery prediction/model inventory failed: ' + canonical(audit))
    return audit


def infer(root, model_path, provenance_path, *, adapter_path=None, adapter_identity_path=None, batch_size=16, max_length=8192):
    from contract_evidence.runtime.neural_anchor_inference import load_local_model
    from contract_evidence.runtime.neural_proposal_inference import infer_candidate_proposals
    root = Path(root); config = _verify(root, queries=True, policy=True); out = root / 'predictions/recovery'
    out.mkdir(parents=True, exist_ok=False)
    run_id = root.name + ':recovery:' + str(time.time_ns())
    write(out / 'started.json', dict(run_id=run_id, new_queries_sha256=file_sha256(root / 'new-queries.json'),
        policy_sha256=file_sha256(root / 'policy.json'), batch_size=batch_size, max_length=max_length))
    tokenizer, model, identity, binding = load_local_model(model_path, provenance_path,
        adapter_path=adapter_path, adapter_identity_path=adapter_identity_path, run_id=run_id)
    if previous._immutable(identity) != previous._immutable(config['parent_model_identity']): raise ValueError('Recovery model differs from parent')
    def event(row):
        with (out / 'events.jsonl').open('a', encoding='utf-8') as stream: stream.write(canonical(row) + '\n')
    artifact = infer_candidate_proposals(read(root / 'new-queries.json'), tokenizer, model, identity,
        target_groups=read(root / 'target-groups.json'), max_new_proposals=3,
        batch_size=batch_size, max_length=max_length, on_event=event)
    _verify(root, queries=True, policy=True); audit = _validate_predictions(root, artifact, config)
    write(out / 'artifact.json', artifact)
    write(out / 'manifest.json', dict(identity=identity, model_binding=binding, inventory=audit, implementation=config['code_hashes'],
        new_queries_sha256=file_sha256(root / 'new-queries.json'), target_groups_sha256=file_sha256(root / 'target-groups.json'),
        policy_sha256=file_sha256(root / 'policy.json'), outputs_sha256=file_sha256(out / 'artifact.json'),
        prompt_inventory_sha256=sha256(artifact['prompts']), config=dict(batch_size=batch_size, max_length=max_length, max_new_proposals=3)))
    seal_files(root, 'predictions/recovery/seal.json', ['predictions/recovery/' + name for name in ('started.json', 'artifact.json', 'manifest.json')])
    return audit


def read_predictions(root, config):
    verify_seal(root, 'predictions/recovery/seal.json'); artifact = read(root / 'predictions/recovery/artifact.json')
    manifest = read(root / 'predictions/recovery/manifest.json')
    if (manifest['implementation'] != config['code_hashes'] or manifest['new_queries_sha256'] != file_sha256(root / 'new-queries.json')
            or manifest['target_groups_sha256'] != file_sha256(root / 'target-groups.json')
            or manifest['policy_sha256'] != file_sha256(root / 'policy.json')
            or manifest['outputs_sha256'] != file_sha256(root / 'predictions/recovery/artifact.json')
            or manifest['prompt_inventory_sha256'] != sha256(artifact['prompts'])
            or previous._immutable(manifest['identity']) != previous._immutable(config['parent_model_identity'])):
        raise ValueError('Recovery prediction manifest bindings changed')
    _validate_predictions(root, artifact, config); return artifact


def finalize_case(record, native, context, new_signals, *, query_options, paging_options, recovery_options=None):
    from contract_evidence.collection.neural_candidates import augment_candidate_pool
    from contract_evidence.evaluations.neural_recall_validation import build_pool_geometry
    baseline = augment_candidate_pool(record, native, [], query_options=query_options)
    recovery_context = dict(context, query_options=query_options, paging_options=paging_options, recovery_options=recovery_options)
    pool = augment_candidate_pool(record, native, context['parent_signals'] + new_signals,
        query_options=query_options, paging_options=paging_options, recovery_context=recovery_context)
    result = dict(pool=pool, **build_pool_geometry(record, native, pool, baseline))
    parent_signals = {s['id'] for s in context['parent_pool']['signals'] if s.get('id')}
    if not parent_signals <= {s['id'] for s in pool['signals'] if s.get('id')}:
        raise ValueError('Recovery removed a parent model signal')
    parent_entries = {entry['id']: entry for entry in context['parent_pool']['entries']}
    entries = {entry['id']: entry for entry in pool['entries']}
    for ident, parent in parent_entries.items():
        if ident not in entries: raise ValueError('Recovery removed a parent pool entry')
        for field in ('native_snapshot', 'native_anchors', 'static_swc_votes', 'record_ids', 'categories'):
            if entries[ident].get(field) != parent.get(field): raise ValueError('Recovery changed parent native pool fields')
        for field in ('neural_anchors', 'neural_hypotheses', 'witnessed_links'):
            if not {sha256(v) for v in parent[field]} <= {sha256(v) for v in entries[ident][field]}:
                raise ValueError('Recovery removed parent neural pool geometry')
    return result


def finalize(root):
    from contract_evidence.runtime.neural_proposal_inference import validate_proposal_inventory, proposal_count_metrics
    root = Path(root); config = _verify(root, queries=True, policy=True); parent = Path(config['parent_root'])
    recovery = read_predictions(root, config); parent_artifact = read(parent / 'merged/sft_paged.json')
    combined = previous.merge_artifacts(parent_artifact, recovery)
    parent_config = read(parent / 'config.json')
    audit = validate_proposal_inventory(read(root / 'queries.json'), combined, target_groups=read(root / 'target-groups.json'),
        max_new_proposals=3, primary_artifact=read(parent / 'primary/artifact.json'), primary_query_ids=parent_config['original_query_ids'])
    if not audit['valid']: raise ValueError('Combined parent/recovery inventory failed: ' + canonical(audit))
    write(root / 'merged/sft_recovery.json', combined)
    members = read(root / 'query-membership.json'); parent_signals, new_signals = ({i: [] for i in config['ids']} for _ in range(2))
    for wire in parent_artifact['predictions']: parent_signals[members[wire['query_id']]].append(wire)
    for wire in recovery['predictions']: new_signals[members[wire['query_id']]].append(wire)
    paths, geometries, totals = ['merged/sft_recovery.json'], [], []
    for identifier in config['ids']:
        record, native, context = case_inputs(root, identifier, config=config, parent_signals=parent_signals[identifier])
        result = finalize_case(record, native, context, new_signals[identifier], query_options=config['query_options'],
            paging_options=config['paging_options'], recovery_options=config['recovery_options'])
        path = f'pools/{NEW_ARM}/{identifier}.json'; write(root / path, result); paths.append(path)
        path = f'atomic/{NEW_ARM}/{identifier}.json'; write(root / path, result['atomic']); geometries.append(path)
        totals.append(dict(id=identifier, **result['counts']))
    write(root / 'candidate-summary.json', dict(schema='neural-recovery-counts-v1', per_record=totals, parent_arms_retained_by_reference=config['parent_arms'],
        parent_root=str(parent), new_proposal_cost=proposal_count_metrics(recovery), combined_inventory=audit,
        max_new_proposals=3, model_identity=config['parent_model_identity'], scope='source-only pools and fixed atomic geometry; annotations unopened'))
    _verify(root, queries=True, policy=True)
    seal_files(root, 'outputs-seal.json', paths + geometries + ['candidate-summary.json', 'native-seal.json', 'queries-seal.json', 'policy-seal.json', 'predictions/recovery/seal.json'])
    seal_files(root, 'atomic-seal.json', geometries + ['outputs-seal.json'])
    return dict(records=len(config['ids']), arms=config['arms'], sealed=True)


def evaluate(root, annotations, *, expected_mapped=221, expected_unmapped=1):
    from contract_evidence.evaluations.alignment_validation import _annotation, _contains_tokens
    from contract_evidence.source.atomic_spans import policy_metadata
    root = Path(root); config = _verify(root, queries=True, policy=True, outputs=True); read_predictions(root, config)
    # All parent/current source, runtime, prediction, pool and geometry seals passed.
    labels = read(annotations); lookup = {row['id']: row for row in labels.get('records', [])}
    parent = Path(config['parent_root']); counts = {a: Counter(mapped_sites=0, unmapped_sites=0, complete_atomic_covered=0, legacy_anchor_overlap_covered=0) for a in config['arms']}; records = []
    for identifier in config['ids']:
        record = read(parent / f'inputs/{identifier}.json'); annotation = _annotation(record, lookup.get(identifier))
        pools = {a: read((root if a == NEW_ARM else parent) / f'pools/{a}/{identifier}.json') for a in config['arms']}; sites = []
        for site in annotation['sites']:
            coverage = {}
            for arm, pool in pools.items():
                atomic = _contains_tokens(pool['atomic']['spans'], site['ranges'], record.get('filename', 'contract.sol'))
                anchors = pool['validation']['native_core_ranges'] + pool['validation']['neural_core_ranges']
                overlap = any(_contains_tokens(anchors, [token], record.get('filename', 'contract.sol')) for token in site['ranges'])
                counts[arm]['mapped_sites'] += bool(site['ranges']); counts[arm]['unmapped_sites'] += not bool(site['ranges'])
                counts[arm]['complete_atomic_covered'] += atomic; counts[arm]['legacy_anchor_overlap_covered'] += overlap
                coverage[arm] = dict(complete_atomic=atomic, legacy_anchor_overlap=overlap)
            sites.append(dict(raw_line=site['raw_line'], mapped=bool(site['ranges']), coverage=coverage))
        records.append(dict(id=identifier, status=annotation['status'], sites=sites, raw_sources=annotation['raw_sources']))
    if any(c['mapped_sites'] != expected_mapped or c['unmapped_sites'] != expected_unmapped for c in counts.values()): raise ValueError('Fixed annotation denominator changed')
    result = dict(schema='neural-recovery-coverage-v1', policy=policy_metadata(), records=records, per_arm={a: dict(c) for a, c in counts.items()},
        annotation_manifest_sha256=file_sha256(annotations), outputs_seal_sha256=file_sha256(root / 'outputs-seal.json'),
        atomic_seal_sha256=file_sha256(root / 'atomic-seal.json'), parent_root=str(parent),
        metrics=dict(complete_atomic='all mapped code tokens in unchanged complete atomic union', legacy_anchor_overlap='any mapped code token in source-validated anchors'),
        interpretation='candidate hypotheses only; no full-function, full-slice or vulnerability verdict credit')
    _verify(root, queries=True, policy=True, outputs=True); write(root / 'evaluation.json', result); return result


def parser():
    p = argparse.ArgumentParser(description=__doc__); sub = p.add_subparsers(dest='stage', required=True)
    child = sub.add_parser('prepare'); child.add_argument('--parent', required=True); child.add_argument('--output', required=True); child.add_argument('--expected-count', type=int, default=143)
    child.add_argument('--recovery-options', help='JSON source-complexity caps')
    for name in ('prepare-queries', 'finalize'):
        child = sub.add_parser(name); child.add_argument('--root', required=True)
    child = sub.add_parser('freeze-policy'); child.add_argument('--root', required=True); child.add_argument('--policy', required=True)
    child = sub.add_parser('infer'); child.add_argument('--root', required=True); child.add_argument('--model', default='.models/Qwen2.5-Coder-3B-Instruct')
    child.add_argument('--model-provenance', default='work/small-model-candidates-20261112/model-provenance.json'); child.add_argument('--adapter', required=True); child.add_argument('--adapter-identity', required=True)
    child.add_argument('--batch-size', type=int, default=16); child.add_argument('--max-length', type=int, default=8192)
    child = sub.add_parser('evaluate'); child.add_argument('--root', required=True); child.add_argument('--annotations', required=True)
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    if args.stage == 'prepare': result = prepare(args.parent, args.output, expected_count=args.expected_count, recovery_options=None if args.recovery_options is None else json.loads(args.recovery_options))
    elif args.stage == 'prepare-queries': result = prepare_queries(args.root)
    elif args.stage == 'freeze-policy': result = freeze_policy(args.root, args.policy)
    elif args.stage == 'infer': result = infer(args.root, args.model, args.model_provenance, adapter_path=args.adapter, adapter_identity_path=args.adapter_identity, batch_size=args.batch_size, max_length=args.max_length)
    elif args.stage == 'finalize': result = finalize(args.root)
    else: result = evaluate(args.root, args.annotations)
    print(canonical(result), flush=True)


if __name__ == '__main__': main()
