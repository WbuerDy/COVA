#!/usr/bin/env python3
"""Immutable staged candidate-only recall ablation; annotations enter evaluate only.

prepare -> prepare-queries -> freeze-policy -> seal-primary -> infer (two
independent inventories) -> finalize -> evaluate. CPU helpers are public so a
caller may parallelize per-record preparation and finalization without changing
which inputs are trusted or when the annotation boundary opens.
"""
import argparse
from collections import Counter
import copy
import json
from pathlib import Path
import re
import shutil
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from contract_evidence.runtime.neural_anchor_inference import canonical, sha256, file_sha256, validate_identity
from scripts.experiments.run_neural_candidate_ablation import read, write, seal_files, verify_seal, validate_prediction_inventory

ARMS = ('native', 'sft_primary', 'sft_diverse', 'sft_paged')
INFERENCE_ARMS = ('sft_diverse', 'sft_pages')
_HEX = re.compile(r'[0-9a-f]{64}')


def implementation_hashes():
    """Candidate dependencies only; unrelated corpus/trainer files may evolve."""
    paths = [Path(__file__), ROOT / 'contract_evidence/learning/neural_anchor_schema.py',
        ROOT / 'scripts/experiments/run_neural_candidate_ablation.py',
        ROOT / 'contract_evidence/learning/small_model_schema.py',
        ROOT / 'scripts/training/train_small_candidate.py',
        ROOT / 'contract_evidence/learning/small_model_training.py']
    for folder in ('collection', 'source', 'compiler', 'common', 'evidence', 'runtime', 'evaluations'):
        paths.extend((ROOT / 'contract_evidence' / folder).rglob('*.py'))
    paths.extend((ROOT / 'contract_evidence').glob('*.py'))
    return {str(p.relative_to(ROOT)): file_sha256(p) for p in sorted(set(paths))}


def _copy(source, target):
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open('xb') as output, Path(source).open('rb') as input_stream:
        shutil.copyfileobj(input_stream, output)


def _immutable(identity):
    identity = validate_identity(identity)
    return {k: identity[k] for k in ('base_revision', 'adapter_sha256')}


def _ids(config, expected_count):
    ids = config.get('ids')
    if (not isinstance(ids, list) or len(ids) != expected_count or len(set(ids)) != len(ids)
            or any(not isinstance(i, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', i) or i in {'.', '..'} for i in ids)):
        raise ValueError('Invalid fixed record inventory')
    return ids


def _require_files(seal, paths):
    if not set(paths) <= set(seal['files']):
        raise ValueError('Incomplete sealed file inventory')


def _baseline_inventory(baseline, expected_count):
    """Never opens baseline pools, evaluations, annotations or miss attribution."""
    native = verify_seal(baseline, 'native-seal.json')
    frozen = verify_seal(baseline, 'queries-seal.json')
    predictions = verify_seal(baseline, 'predictions/sft3b/seal.json')
    config = read(baseline / 'config.json')
    ids = _ids(config, expected_count)
    _require_files(native, ['config.json'] + [f'{folder}/{i}.json' for i in ids for folder in ('inputs', 'native')])
    _require_files(frozen, ['native-seal.json', 'queries.json', 'query-membership.json'] + [f'queries/{i}.json' for i in ids])
    _require_files(predictions, ['predictions/sft3b/' + n for n in ('artifact.json', 'manifest.json', 'started.json')])
    queries, members = read(baseline / 'queries.json'), read(baseline / 'query-membership.json')
    collected, expected_members = [], {}
    for identifier in ids:
        record = read(baseline / f'inputs/{identifier}.json')
        if record.get('id') != identifier:
            raise ValueError('Source record ID mismatch')
        for query in read(baseline / f'queries/{identifier}.json')['queries']:
            if query['id'] in expected_members:
                raise ValueError('Duplicate original query ID')
            collected.append(query)
            expected_members[query['id']] = identifier
    if collected != queries or members != expected_members:
        raise ValueError('Incomplete original queries/membership')
    artifact = read(baseline / 'predictions/sft3b/artifact.json')
    validate_prediction_inventory(queries, artifact)
    if not {p['query_id'] for p in artifact['predictions']} <= {p['query_id'] for p in artifact.get('prompts', [])}:
        raise ValueError('Incomplete original prompt inventory')
    manifest = read(baseline / 'predictions/sft3b/manifest.json')
    immutable = _immutable(manifest['identity'])
    if immutable['adapter_sha256'] is None:
        raise ValueError('Original SFT adapter identity required')
    if (manifest.get('outputs_sha256') != file_sha256(baseline / 'predictions/sft3b/artifact.json')
            or manifest.get('queries_sha256') != file_sha256(baseline / 'queries.json')
            or manifest.get('source_input_hashes') != native['files']
            or any(_immutable(row['model_identity']) != immutable for row in artifact['predictions'])):
        raise ValueError('Original model/source/query/output binding mismatch')
    # Runtime verifies pair membership, complete primaries and prompt shape even
    # at zero budget. Historical token hashes remain bound to unchanged queries.
    from contract_evidence.runtime.neural_proposal_inference import _primary_inventory
    _primary_inventory({q['id']: q for q in queries}, artifact, [q['id'] for q in queries], manifest['identity'])
    return config, queries, members, artifact, manifest


def prepare(baseline, output, *, expected_count=143, paging_options=None):
    baseline, root = Path(baseline).resolve(), Path(output).resolve()
    if root.exists():
        raise FileExistsError('Immutable experiment root already exists: ' + str(root))
    before = implementation_hashes()
    old_config, queries, members, artifact, manifest = _baseline_inventory(baseline, expected_count)
    from contract_evidence.collection.neural_query_pages import _paging_options
    paging_options = _paging_options({} if paging_options is None else paging_options)
    root.mkdir(parents=True, exist_ok=False)
    config = dict(schema='neural-recall-ablation-v1', ids=old_config['ids'], arms=list(ARMS),
        inference_arms=list(INFERENCE_ARMS), expected_count=expected_count,
        query_options=old_config['query_options'], paging_options=paging_options,
        alignment_options=old_config.get('alignment_options', {}), code_hashes=before,
        baseline_root=str(baseline), baseline_config_sha256=file_sha256(baseline / 'config.json'),
        original_query_ids=[q['id'] for q in queries], original_model_identity=manifest['identity'],
        purpose='bounded uncertain candidate hypotheses; zero independent neural static votes', created_at=time.time())
    write(root / 'config.json', config)
    copies = []
    for identifier in config['ids']:
        for folder in ('inputs', 'native'):
            name = f'{folder}/{identifier}.json'
            _copy(baseline / name, root / name); copies.append(name)
        name = f'queries/{identifier}.json'
        _copy(baseline / name, root / 'original' / name); copies.append('original/' + name)
    for name in ('config.json', 'native-seal.json', 'queries-seal.json', 'queries.json', 'query-membership.json'):
        _copy(baseline / name, root / 'original' / name); copies.append('original/' + name)
    for name in ('artifact.json', 'manifest.json', 'started.json', 'seal.json'):
        _copy(baseline / 'predictions/sft3b' / name, root / 'primary' / name); copies.append('primary/' + name)
    references = dict(baseline_root=str(baseline), baseline_config_sha256=file_sha256(baseline / 'config.json'),
        baseline_code_hashes=old_config.get('code_hashes', {}),
        files={name: file_sha256(root / name) for name in copies}, original_queries=len(queries),
        native_inventory={i: dict(input_sha256=file_sha256(root / f'inputs/{i}.json'),
            native_sha256=file_sha256(root / f'native/{i}.json')) for i in config['ids']})
    write(root / 'baseline-references.json', references)
    after = implementation_hashes()
    if before != after:
        raise ValueError('Candidate implementation changed during prepare; partial root retained')
    write(root / 'native-generation-manifest.json', dict(implementation_before=before, implementation_after=after,
        mode='byte-identical frozen native/source reuse', records=len(config['ids'])))
    seal_files(root, 'native-seal.json', copies + ['config.json', 'baseline-references.json', 'native-generation-manifest.json'])
    return dict(root=str(root), records=len(config['ids']), original_queries=len(queries))


def _verify(root, *, queries=False, policy=False, outputs=False):
    root = Path(root)
    verify_seal(root, 'native-seal.json')
    config = read(root / 'config.json')
    if implementation_hashes() != config['code_hashes']:
        raise ValueError('Sealed candidate implementation changed')
    if queries:
        verify_seal(root, 'queries-seal.json')
    if policy:
        verify_seal(root, 'policy-seal.json')
        validate_policy(read(root / 'policy.json'))
    if outputs:
        for arm in ('sft_primary',) + INFERENCE_ARMS:
            verify_seal(root, f'predictions/{arm}/seal.json')
        verify_seal(root, 'outputs-seal.json')
        verify_seal(root, 'atomic-seal.json')
    return config


def prepare_case_queries(record, native, old_queries, *, query_options, paging_options):
    """Pure per-record source-only preparation, suitable for a process pool."""
    from contract_evidence.collection.neural_query_pages import build_neural_paged_queries
    from contract_evidence.collection.neural_target_groups import build_neural_target_sidecar
    from contract_evidence.learning.neural_anchor_schema import anchor_messages
    built = build_neural_paged_queries(record, native, **query_options, paging_options=paging_options)
    actual = built['queries'][:len(old_queries)]
    if actual != old_queries or [anchor_messages(q) for q in actual] != [anchor_messages(q) for q in old_queries]:
        raise ValueError('Original query or prompt changed under current source builder')
    if built['audit']['page_audit']['original_query_ids'] != [q['id'] for q in old_queries]:
        raise ValueError('Original query inventory changed')
    return dict(built=built, target_groups=build_neural_target_sidecar(record, native, built['queries']))


def prepare_queries(root):
    root = Path(root); config = _verify(root)
    if (root / 'queries-seal.json').exists():
        raise FileExistsError('Query stage already sealed')
    all_queries, members, entries, audits, paths = [], {}, {}, {}, []
    for identifier in config['ids']:
        result = prepare_case_queries(read(root / f'inputs/{identifier}.json'), read(root / f'native/{identifier}.json'),
            read(root / f'original/queries/{identifier}.json')['queries'],
            query_options=config['query_options'], paging_options=config['paging_options'])
        for query in result['built']['queries']:
            if query['id'] in members:
                raise ValueError('Cross-record query collision')
            members[query['id']] = identifier
            all_queries.append(query)
        entries.update(result['target_groups']['queries']); audits[identifier] = result['target_groups']['audit']
        for folder, value in (('queries', result['built']), ('target-groups', result['target_groups'])):
            path = f'{folder}/{identifier}.json'; write(root / path, value); paths.append(path)
    # Global inventory keeps the full original order before every new page.
    old_ids = config['original_query_ids']; by_id = {q['id']: q for q in all_queries}
    originals = [by_id[qid] for qid in old_ids]
    if originals != read(root / 'original/queries.json'):
        raise ValueError('Original complete query inventory changed')
    pages = [q for q in all_queries if q['id'] not in set(old_ids)]
    all_queries = originals + pages
    groups = dict(schema='neural-target-sidecar-v1', queries=entries, audit=dict(records=audits))
    groups['integrity_sha256'] = sha256(groups)
    for path, value in (('queries.json', all_queries), ('query-membership.json', members),
            ('target-groups.json', groups), ('query-subsets.json', dict(original=old_ids, pages=[q['id'] for q in pages]))):
        write(root / path, value); paths.append(path)
    _verify(root)
    seal_files(root, 'queries-seal.json', paths + ['native-seal.json'])
    return dict(queries=len(all_queries), original_queries=len(originals), new_queries=len(pages), records=len(config['ids']))


def validate_policy(policy):
    """Verify the actual external validation evidence and predeclared tie-break."""
    if (not isinstance(policy, dict) or policy.get('schema') != 'neural-recall-external-policy-v1'
            or policy.get('external_validation') is not True
            or policy.get('selection_data_role') != 'external_validation'
            or policy.get('benchmark_annotations_opened') is not False):
        raise ValueError('Policy must be selected on external validation with benchmark annotations unopened')
    budget = policy.get('max_new_proposals')
    if type(budget) is not int or not 0 <= budget <= 3:
        raise ValueError('External policy budget must be in [0,3]')
    for key, location in (('data_sha256', 'data_manifest_path'), ('outputs_sha256', 'output_path')):
        if not isinstance(policy.get(key), str) or not _HEX.fullmatch(policy[key]):
            raise ValueError('Missing external policy evidence hash: ' + key)
        if not isinstance(policy.get(location), str) or not policy[location]:
            raise ValueError('Missing external evidence path: ' + location)
        if file_sha256(policy[location]) != policy[key]:
            raise ValueError('External evidence changed: ' + location)
    _immutable(policy['model_identity'])
    if not isinstance(policy.get('model_binding'), dict):
        raise ValueError('External immutable model binding required')
    budgets = policy.get('budgets')
    if not isinstance(budgets, list) or {row.get('max_new_proposals') for row in budgets} != set(range(4)):
        raise ValueError('All four predeclared external budgets required')
    from contract_evidence.evaluations.neural_recall_validation import select_external_budget
    if select_external_budget(budgets)['max_new_proposals'] != budget:
        raise ValueError('Selected budget differs from frozen external tie-break')
    for path, expected in policy.get('code_hashes', {}).items():
        if file_sha256(ROOT / path) != expected:
            raise ValueError('External policy implementation changed: ' + path)
    return dict(policy)


def freeze_policy(root, policy_path):
    root = Path(root); config = _verify(root, queries=True)
    policy = validate_policy(read(policy_path))
    if _immutable(policy['model_identity']) != _immutable(config['original_model_identity']):
        raise ValueError('Old-model ablation policy must bind the original immutable SFT model')
    write(root / 'policy.json', policy)
    write(root / 'policy-provenance.json', dict(input_sha256=file_sha256(policy_path),
        code_hashes=config['code_hashes'], queries_sha256=file_sha256(root / 'queries.json'), frozen_at=time.time()))
    seal_files(root, 'policy-seal.json', ['policy.json', 'policy-provenance.json', 'queries-seal.json', 'native-seal.json'])
    return dict(max_new_proposals=policy['max_new_proposals'], sealed=True)


def _inventory(root, arm):
    queries = read(root / 'queries.json'); subsets = read(root / 'query-subsets.json')
    keep = set(subsets['pages'] if arm == 'sft_pages' else subsets['original'])
    return [q for q in queries if q['id'] in keep]


def _validate_artifact(root, arm, artifact):
    from contract_evidence.runtime.neural_proposal_inference import validate_proposal_inventory
    queries = _inventory(root, arm)
    primary = None if arm == 'sft_pages' else read(root / 'primary/artifact.json')
    budget = 0 if arm == 'sft_primary' else read(root / 'policy.json')['max_new_proposals']
    audit = validate_proposal_inventory(queries, artifact, target_groups=read(root / 'target-groups.json'),
        max_new_proposals=budget, primary_artifact=primary,
        primary_query_ids=None if primary is None else read(root / 'query-subsets.json')['original'])
    if not audit['valid']:
        raise ValueError('Invalid ' + arm + ' proposal inventory: ' + canonical(audit['issues']))
    return audit


def _reserve(root, arm, batch_size, max_length):
    out = root / 'predictions' / arm
    out.mkdir(parents=True, exist_ok=False)
    write(out / 'started.json', dict(arm=arm, run_id=root.name + ':' + arm + ':' + str(time.time_ns()),
        queries_sha256=sha256(_inventory(root, arm)), policy_sha256=file_sha256(root / 'policy.json'),
        batch_size=batch_size, max_length=max_length, started_at=time.time()))
    return out


def _complete(root, arm, artifact, identity, binding, *, batch_size, max_length):
    config = _verify(root, queries=True, policy=True)
    audit = _validate_artifact(root, arm, artifact)
    expected = _immutable(config['original_model_identity'])
    if _immutable(identity) != expected or any(_immutable(p['model_identity']) != expected for p in artifact['predictions']):
        raise ValueError('Ablation artifact model identity mismatch')
    out = root / 'predictions' / arm
    write(out / 'artifact.json', artifact)
    write(out / 'manifest.json', dict(arm=arm, identity=identity, binding=binding,
        inventory=audit, outputs_sha256=file_sha256(out / 'artifact.json'),
        queries_sha256=sha256(_inventory(root, arm)), global_queries_sha256=file_sha256(root / 'queries.json'),
        target_groups_sha256=file_sha256(root / 'target-groups.json'), policy_sha256=file_sha256(root / 'policy.json'),
        prompt_inventory_sha256=sha256(artifact['prompts']), implementation=config['code_hashes'],
        config=dict(batch_size=batch_size, max_length=max_length,
            max_new_proposals=0 if arm == 'sft_primary' else read(root / 'policy.json')['max_new_proposals']), completed_at=time.time()))
    seal_files(root, f'predictions/{arm}/seal.json', [f'predictions/{arm}/' + n for n in ('started.json', 'artifact.json', 'manifest.json')])
    return audit


def seal_primary(root):
    """Wrap sealed originals at budget zero without loading weights or a tokenizer.

    Historical prompt hashes are copied from the verified original artifact.
    Runtime wrapping omits those hashes only to avoid redundant tokenization;
    the completed artifact is validated against the full original inventory.
    """
    from contract_evidence.runtime.neural_proposal_inference import infer_candidate_proposals
    root = Path(root); config = _verify(root, queries=True, policy=True)
    _reserve(root, 'sft_primary', 0, 0)
    primary = read(root / 'primary/artifact.json')
    wrapping = copy.deepcopy(primary); wrapping['prompts'] = []
    artifact = infer_candidate_proposals(_inventory(root, 'sft_primary'), None, None, config['original_model_identity'],
        target_groups=read(root / 'target-groups.json'), primary_artifact=wrapping,
        primary_query_ids=read(root / 'query-subsets.json')['original'], max_new_proposals=0)
    artifact['prompts'] = copy.deepcopy(primary.get('prompts', []))
    return _complete(root, 'sft_primary', artifact, config['original_model_identity'],
        dict(mode='verified sealed historical primary; no generation', historical_manifest_sha256=file_sha256(root / 'primary/manifest.json')),
        batch_size=0, max_length=0)


def infer(root, arm, model_path, provenance_path, *, adapter_path=None, adapter_identity_path=None, batch_size=16, max_length=8192):
    from contract_evidence.runtime.neural_anchor_inference import load_local_model
    from contract_evidence.runtime.neural_proposal_inference import infer_candidate_proposals
    root = Path(root); config = _verify(root, queries=True, policy=True)
    if arm not in INFERENCE_ARMS:
        raise ValueError('Unsupported inference arm')
    out = _reserve(root, arm, batch_size, max_length)
    tokenizer, model, identity, binding = load_local_model(model_path, provenance_path,
        adapter_path=adapter_path, adapter_identity_path=adapter_identity_path, run_id=read(out / 'started.json')['run_id'])
    if _immutable(identity) != _immutable(config['original_model_identity']):
        raise ValueError('Different adapter cannot reuse old primary or enter old-model ablation')
    primary = read(root / 'primary/artifact.json') if arm == 'sft_diverse' else None
    def event(row):
        with (out / 'events.jsonl').open('a', encoding='utf-8') as stream:
            stream.write(canonical(row) + '\n')
    artifact = infer_candidate_proposals(_inventory(root, arm), tokenizer, model, identity,
        target_groups=read(root / 'target-groups.json'), primary_artifact=primary,
        primary_query_ids=None if primary is None else read(root / 'query-subsets.json')['original'],
        max_new_proposals=read(root / 'policy.json')['max_new_proposals'],
        batch_size=batch_size, max_length=max_length, on_event=event)
    return _complete(root, arm, artifact, identity, binding, batch_size=batch_size, max_length=max_length)


def merge_artifacts(*artifacts):
    """Merge disjoint query inventories, adjusting every flat round reference."""
    merged = dict(schema='neural-proposals-v1', predictions=[], rejected=[], outcomes=[], events=[], prompts=[])
    seen = set()
    for artifact in artifacts:
        ids = [row['query_id'] for row in artifact['outcomes']]
        if len(ids) != len(set(ids)) or seen.intersection(ids):
            raise ValueError('Artifact query inventories must be disjoint')
        seen.update(ids)
        offsets = dict(prediction_index=len(merged['predictions']), rejection_index=len(merged['rejected']))
        for outcome in copy.deepcopy(artifact['outcomes']):
            for row in outcome['rounds']:
                for key, offset in offsets.items():
                    if key in row:
                        row[key] += offset
            merged['outcomes'].append(outcome)
        for key in ('predictions', 'rejected', 'events', 'prompts'):
            merged[key].extend(copy.deepcopy(artifact[key]))
    return merged


def finalize_case(record, native, signals_by_arm, *, query_options, paging_options):
    """Pure source-only per-record pools/geometry helper for parallel callers."""
    from contract_evidence.collection.neural_candidates import augment_candidate_pool
    from contract_evidence.evaluations.neural_recall_validation import build_pool_geometry
    baseline = augment_candidate_pool(record, native, [], query_options=query_options)
    result = {}
    for arm in ARMS:
        pool = baseline if arm == 'native' else augment_candidate_pool(record, native, signals_by_arm[arm],
            query_options=query_options, paging_options=paging_options)
        result[arm] = dict(pool=pool, **build_pool_geometry(record, native, pool, baseline))
    return result


def _read_prediction(root, arm):
    verify_seal(root, f'predictions/{arm}/seal.json')
    artifact = read(root / f'predictions/{arm}/artifact.json')
    manifest = read(root / f'predictions/{arm}/manifest.json')
    config = read(root / 'config.json')
    if (manifest['implementation'] != config['code_hashes']
            or manifest['outputs_sha256'] != file_sha256(root / f'predictions/{arm}/artifact.json')
            or manifest['queries_sha256'] != sha256(_inventory(root, arm))
            or manifest['global_queries_sha256'] != file_sha256(root / 'queries.json')
            or manifest['target_groups_sha256'] != file_sha256(root / 'target-groups.json')
            or manifest['policy_sha256'] != file_sha256(root / 'policy.json')
            or manifest['prompt_inventory_sha256'] != sha256(artifact['prompts'])
            or _immutable(manifest['identity']) != _immutable(config['original_model_identity'])
            or any(_immutable(p['model_identity']) != _immutable(config['original_model_identity']) for p in artifact['predictions'])):
        raise ValueError('Prediction manifest binding mismatch: ' + arm)
    _validate_artifact(root, arm, artifact)
    return artifact


def finalize(root):
    from contract_evidence.runtime.neural_proposal_inference import validate_proposal_inventory, proposal_count_metrics
    from contract_evidence.source.atomic_spans import policy_metadata
    root = Path(root); config = _verify(root, queries=True, policy=True)
    artifacts = {arm: _read_prediction(root, arm) for arm in ('sft_primary',) + INFERENCE_ARMS}
    merged = merge_artifacts(artifacts['sft_diverse'], artifacts['sft_pages'])
    audit = validate_proposal_inventory(read(root / 'queries.json'), merged, target_groups=read(root / 'target-groups.json'),
        max_new_proposals=read(root / 'policy.json')['max_new_proposals'], primary_artifact=read(root / 'primary/artifact.json'),
        primary_query_ids=config['original_query_ids'])
    if not audit['valid']:
        raise ValueError('Merged paged inventory failed: ' + canonical(audit['issues']))
    artifacts['sft_paged'] = merged
    write(root / 'merged/sft_paged.json', merged)
    members = read(root / 'query-membership.json')
    totals, paths, geometry_paths = {arm: [] for arm in ARMS}, ['merged/sft_paged.json'], []
    for identifier in config['ids']:
        signals = {arm: [p for p in artifacts[arm]['predictions'] if members[p['query_id']] == identifier]
            for arm in ARMS if arm != 'native'}
        result = finalize_case(read(root / f'inputs/{identifier}.json'), read(root / f'native/{identifier}.json'), signals,
            query_options=config['query_options'], paging_options=config['paging_options'])
        for arm, value in result.items():
            path = f'pools/{arm}/{identifier}.json'; write(root / path, value); paths.append(path)
            geometry_path = f'atomic/{arm}/{identifier}.json'
            write(root / geometry_path, value['atomic']); geometry_paths.append(geometry_path)
            totals[arm].append(dict(id=identifier, **value['counts']))
    summary = dict(schema='candidate-recall-counts-v1', records=len(config['ids']), policy=policy_metadata(),
        per_arm=totals, proposal_cost={a: proposal_count_metrics(v) for a, v in artifacts.items()},
        inventory={a: _validate_artifact(root, a, artifacts[a]) for a in ('sft_primary',) + INFERENCE_ARMS},
        merged_inventory=audit, model_identity=config['original_model_identity'],
        max_new_proposals=read(root / 'policy.json')['max_new_proposals'],
        scope='source-only complete pools and fixed atomic geometry; annotations unopened')
    write(root / 'candidate-summary.json', summary); paths.append('candidate-summary.json')
    _verify(root, queries=True, policy=True)
    prerequisites = ['native-seal.json', 'queries-seal.json', 'policy-seal.json'] + [f'predictions/{a}/seal.json' for a in ('sft_primary',) + INFERENCE_ARMS]
    seal_files(root, 'outputs-seal.json', paths + geometry_paths + prerequisites)
    seal_files(root, 'atomic-seal.json', geometry_paths + ['outputs-seal.json'])
    return dict(records=len(config['ids']), arms=list(ARMS), sealed=True)


def evaluate(root, annotations, *, expected_mapped=221, expected_unmapped=1):
    """Explicit annotation boundary after every complete artifact and code seal."""
    from contract_evidence.evaluations.alignment_validation import _annotation, _contains_tokens
    from contract_evidence.source.atomic_spans import policy_metadata
    root = Path(root); config = _verify(root, queries=True, policy=True, outputs=True)
    for arm in ('sft_primary',) + INFERENCE_ARMS:
        _read_prediction(root, arm)
    # Annotation file and transitive raw source labels are first opened here.
    manifest = read(annotations); lookup = {row['id']: row for row in manifest.get('records', [])}
    counts = {a: Counter(mapped_sites=0, unmapped_sites=0, complete_atomic_covered=0, legacy_anchor_overlap_covered=0) for a in ARMS}
    details = []
    for identifier in config['ids']:
        record = read(root / f'inputs/{identifier}.json')
        annotation = _annotation(record, lookup.get(identifier)); site_rows = []
        pools = {a: read(root / f'pools/{a}/{identifier}.json') for a in ARMS}
        for site in annotation['sites']:
            coverage = {}
            for arm, pool in pools.items():
                atomic = _contains_tokens(pool['atomic']['spans'], site['ranges'], record.get('filename', 'contract.sol'))
                anchor_ranges = pool['validation']['native_core_ranges'] + pool['validation']['neural_core_ranges']
                overlap = any(_contains_tokens(anchor_ranges, [token], record.get('filename', 'contract.sol')) for token in site['ranges'])
                counts[arm]['mapped_sites'] += bool(site['ranges']); counts[arm]['unmapped_sites'] += not bool(site['ranges'])
                counts[arm]['complete_atomic_covered'] += atomic; counts[arm]['legacy_anchor_overlap_covered'] += overlap
                coverage[arm] = dict(complete_atomic=atomic, legacy_anchor_overlap=overlap)
            site_rows.append(dict(raw_line=site['raw_line'], mapped=bool(site['ranges']), coverage=coverage))
        details.append(dict(id=identifier, status=annotation['status'], sites=site_rows, raw_sources=annotation['raw_sources']))
    if any(c['mapped_sites'] != expected_mapped or c['unmapped_sites'] != expected_unmapped for c in counts.values()):
        raise ValueError('Fixed annotation denominator changed')
    result = dict(schema='neural-recall-coverage-v1', policy=policy_metadata(), records=details,
        per_arm={a: dict(c) for a, c in counts.items()}, annotation_manifest_sha256=file_sha256(annotations),
        outputs_seal_sha256=file_sha256(root / 'outputs-seal.json'), atomic_seal_sha256=file_sha256(root / 'atomic-seal.json'),
        metrics=dict(complete_atomic='all mapped code tokens covered by fixed complete atomic statement union',
            legacy_anchor_overlap='any mapped code token covered by source-validated operation anchors'),
        interpretation='candidate hypotheses only; no whole-function or full-slice credit')
    _verify(root, queries=True, policy=True, outputs=True)
    write(root / 'evaluation.json', result)
    return result


def parser():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='stage', required=True)
    child = sub.add_parser('prepare'); child.add_argument('--baseline', required=True); child.add_argument('--output', required=True)
    child.add_argument('--expected-count', type=int, default=143); child.add_argument('--paging-options', help='JSON object, protocol defaults otherwise')
    for name in ('prepare-queries', 'seal-primary', 'finalize'):
        child = sub.add_parser(name); child.add_argument('--root', required=True)
    child = sub.add_parser('freeze-policy'); child.add_argument('--root', required=True); child.add_argument('--policy', required=True)
    child = sub.add_parser('infer'); child.add_argument('--root', required=True); child.add_argument('--arm', choices=INFERENCE_ARMS, required=True)
    child.add_argument('--model', default='.models/Qwen2.5-Coder-3B-Instruct')
    child.add_argument('--model-provenance', default='work/small-model-candidates-20261112/model-provenance.json')
    child.add_argument('--adapter', required=True); child.add_argument('--adapter-identity', required=True)
    child.add_argument('--batch-size', type=int, default=16); child.add_argument('--max-length', type=int, default=8192)
    child = sub.add_parser('evaluate'); child.add_argument('--root', required=True); child.add_argument('--annotations', required=True)
    return parser


def main(argv=None):
    args = parser().parse_args(argv)
    if args.stage == 'prepare':
        result = prepare(args.baseline, args.output, expected_count=args.expected_count,
            paging_options=None if args.paging_options is None else json.loads(args.paging_options))
    elif args.stage == 'prepare-queries': result = prepare_queries(args.root)
    elif args.stage == 'freeze-policy': result = freeze_policy(args.root, args.policy)
    elif args.stage == 'seal-primary': result = seal_primary(args.root)
    elif args.stage == 'infer':
        result = infer(args.root, args.arm, args.model, args.model_provenance,
            adapter_path=args.adapter, adapter_identity_path=args.adapter_identity,
            batch_size=args.batch_size, max_length=args.max_length)
    elif args.stage == 'finalize': result = finalize(args.root)
    else: result = evaluate(args.root, args.annotations)
    print(canonical(result), flush=True)


if __name__ == '__main__':
    main()
