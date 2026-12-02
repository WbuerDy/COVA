"""Offline reference integrity checks, never semantic or independence proofs.

Review artifacts are externally adjudicated claims. Hashes bind those claims to
the exact target/context; this module cannot establish their truth or authorship.
No reference answers are imported into the inference pipeline.
"""
from collections import Counter
import copy
import hashlib
from pathlib import Path
import re

from contract_evidence.common.schema import digest, strict_json
from contract_evidence.common.taxonomy import SMARTBUGS_LEGACY_UNION_FAMILY_POLICY, family_policy_metadata


POLICY = SMARTBUGS_LEGACY_UNION_FAMILY_POLICY
STATES = {'resolvable', 'genuinely_insufficient', 'unreviewed'}
VERDICTS = {'supported', 'refuted'}
SPLITS = {'train', 'development', 'confirmation', 'excluded', 'unassigned'}


def _object(value, fields, where):
    if not isinstance(value, dict) or set(value) != set(fields.split()):
        raise ValueError(where + ': invalid fields')


def _text(value, where):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(where + ': expected nonempty text')


def _strings(value, where, *, required=False):
    if not isinstance(value, list) or (required and not value):
        raise ValueError(where + ': expected list')
    for item in value:
        _text(item, where)
    if len(set(value)) != len(value):
        raise ValueError(where + ': repeated item')


def _indexed(rows, where):
    if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
        raise ValueError(where + ': expected object list')
    result = {}
    for row in rows:
        _text(row.get('id'), where)
        if row['id'] in result:
            raise ValueError(where + ': duplicate identity')
        result[row['id']] = row
    return result


def _files(rows, root, where):
    indexed = _indexed(rows, where)
    content = {}
    root = Path(root).resolve()
    for identifier, row in indexed.items():
        _object(row, 'id path sha256', where)
        _text(row['path'], where)
        name = Path(row['path'])
        path = (root / name).resolve()
        if name.is_absolute() or not path.is_relative_to(root) or not path.is_file():
            raise ValueError(where + ': artifact outside root or missing')
        if not isinstance(row['sha256'], str) or not re.fullmatch('[0-9a-f]{64}', row['sha256']):
            raise ValueError(where + ': invalid SHA256')
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != row['sha256']:
            raise ValueError(where + ': artifact hash mismatch: ' + identifier)
        content[identifier] = raw
    return indexed, content


def scope_digest(case, sources):
    """Identity for the authorized target/context, excluding truth and review."""
    source_map = _indexed(sources, 'sources')
    try:
        materials = [source_map[s] for s in sorted(case['materials'])]
        return digest(dict(case_id=case['id'], category=case['category'], materials=materials,
            operations=sorted(case['operations'], key=lambda o: o['id']),
            assumptions=sorted(case['assumptions'])))
    except (KeyError, TypeError) as exc:
        raise ValueError('Invalid source-scoped target') from exc


def _review(case, scope, artifacts):
    identifier = case['review_artifact_id']
    needs_review = case['decidability'] != 'unreviewed' or case['world_truth'] is not None
    if identifier is None:
        if needs_review:
            raise ValueError('Adjudicated state or world truth requires a review artifact')
        return None
    if not isinstance(identifier, str) or identifier not in artifacts:
        raise ValueError('Unknown review artifact')
    value = strict_json(artifacts[identifier].decode('utf-8'))
    _object(value, 'schema case_id scope_sha256 world_truth decidability reviewer generator output_blind '
            'method rationale premises operation_ids missing_premises alternatives', 'review')
    if (value['schema'] != 'evidence-reference-review-v1' or value['case_id'] != case['id']
            or value['scope_sha256'] != scope or value['world_truth'] != case['world_truth']
            or value['decidability'] != case['decidability']):
        raise ValueError('Review does not bind the exact source-scoped reference')
    for field in ('reviewer', 'rationale'):
        _text(value[field], 'review ' + field)
    if value['generator'] is not None:
        _text(value['generator'], 'review generator')
    if value['generator'] == value['reviewer'] or value['output_blind'] is not True:
        raise ValueError('Independent output-blind review declaration required')
    if value['method'] not in ('source_review', 'execution_trace', 'mixed'):
        raise ValueError('Unknown review method')
    for field in ('premises', 'operation_ids', 'missing_premises'):
        _strings(value[field], 'review ' + field)
    operation_ids = {o['id'] for o in case['operations']}
    if not operation_ids or not set(value['operation_ids']) <= operation_ids:
        raise ValueError('Review needs source-bound operations')
    if not isinstance(value['alternatives'], list):
        raise ValueError('Review alternatives must be a list')
    for alternative in value['alternatives']:
        _object(alternative, 'verdict explanation', 'alternative')
        if alternative['verdict'] not in VERDICTS:
            raise ValueError('Invalid alternative conclusion')
        _text(alternative['explanation'], 'alternative explanation')
    if case['world_truth'] is not None:
        if not value['premises'] or not value['operation_ids']:
            raise ValueError('World truth requires an independently recorded target argument')
        if case['world_truth'] == 'refuted' and set(value['operation_ids']) != operation_ids:
            raise ValueError('World-truth refutation must cover every target operation')
    if case['decidability'] == 'resolvable':
        if case['world_truth'] not in VERDICTS or not value['premises'] or not value['operation_ids']:
            raise ValueError('Resolvable reference requires truth and a source argument')
        if value['missing_premises'] or value['alternatives']:
            raise ValueError('Resolvable reference cannot have unresolved decisive premises')
    if case['decidability'] == 'genuinely_insufficient':
        if (not value['missing_premises'] or not value['operation_ids']
                or {a['verdict'] for a in value['alternatives']} != VERDICTS):
            raise ValueError('Genuine insufficiency requires a decisive missing premise and alternatives')
    return value


def _components(cases, links, sources, artifacts):
    parents = {c['id']: c['id'] for c in cases}

    def find(key):
        while parents[key] != key:
            parents[key] = parents[parents[key]]
            key = parents[key]
        return key

    def union(left, right):
        parents[find(right)] = find(left)

    seen, edges = {}, []
    for case in cases:
        target_sources = {o['source_id'] for o in case['operations']} or set(case['materials'])
        keys = [('target_source_sha256', sources[s]['sha256']) for s in target_sources]
        keys += [('declared_lineage', key) for key in case['lineage_keys']]
        if case['project_key'] is not None:
            keys.append(('declared_project', case['project_key']))
        for kind, key in sorted(keys):
            if (kind, key) in seen:
                left = seen[(kind, key)]
                union(left, case['id'])
                edges.append(dict(left=left, right=case['id'], kind=kind, value=key))
            else:
                seen[(kind, key)] = case['id']
    if not isinstance(links, list):
        raise ValueError('Links must be a list')
    for link in links:
        _object(link, 'left right kind artifact_id', 'link')
        if (link['left'] not in parents or link['right'] not in parents or link['left'] == link['right']
                or link['kind'] not in {'fork', 'repair_pair', 'near_clone', 'shared_component', 'derived_from'}
                or link['artifact_id'] not in artifacts):
            raise ValueError('Invalid lineage link')
        union(link['left'], link['right'])
        edges.append(copy.deepcopy(link))
    groups = {}
    for case in cases:
        groups.setdefault(find(case['id']), []).append(case)
    components, conflicts = [], []
    for group in groups.values():
        component = dict(case_ids=sorted(c['id'] for c in group),
                         assigned_splits=sorted({c['split'] for c in group} - {'unassigned'}))
        components.append(component)
        if len(component['assigned_splits']) > 1:
            conflicts.append(component)
    return sorted(components, key=lambda c: c['case_ids']), conflicts, edges


def audit_reference(bundle, root):
    """Check reference integrity; external semantic review is still required."""
    _object(bundle, 'schema family_policy sources artifacts cases links', 'reference')
    if bundle['schema'] != 'evidence-reference-v1' or bundle['family_policy'] != POLICY:
        raise ValueError('Unsupported reference schema or family policy')
    policy = family_policy_metadata(POLICY)
    sources, source_bytes = _files(bundle['sources'], root, 'sources')
    artifacts, artifact_bytes = _files(bundle['artifacts'], root, 'artifacts')
    if set(sources) & set(artifacts):
        raise ValueError('Source and review artifact identities must be distinct')
    original = _indexed(bundle['cases'], 'cases')
    if not sources or not original:
        raise ValueError('Reference requires sources and cases')
    families = sorted({policy['category_to_family'][c] for c in policy['target_labels']})
    cases, reviews = [], {}
    for case in original.values():
        _object(case, 'id category materials operations assumptions project_key lineage_keys split '
                'world_truth decidability review_artifact_id', 'case')
        category = case['category']
        if (not isinstance(category, str) or category == 'benchmark_other'
                or policy['category_to_family'].get(category) not in families):
            raise ValueError('Reference requires a registered native mechanism in current scope')
        for field in ('materials', 'assumptions', 'lineage_keys'):
            _strings(case[field], field, required=field == 'materials')
        if not set(case['materials']) <= set(sources):
            raise ValueError('Unknown authorized source')
        if case['project_key'] is not None:
            _text(case['project_key'], 'project key')
        if (case['split'] not in SPLITS or case['decidability'] not in STATES
                or case['world_truth'] not in (None, 'supported', 'refuted')):
            raise ValueError('Invalid split/reference state/world truth')
        operations = _indexed(case['operations'], 'operations')
        for operation in operations.values():
            _object(operation, 'id source_id start_byte end_byte', 'operation')
            if operation['source_id'] not in case['materials']:
                raise ValueError('Operation source is outside authorized material')
            raw = source_bytes[operation['source_id']]
            start, end = operation['start_byte'], operation['end_byte']
            if type(start) is not int or type(end) is not int or not 0 <= start < end <= len(raw):
                raise ValueError('Invalid operation byte span')
            raw[:start].decode('utf-8')
            raw[start:end].decode('utf-8')
        scope = scope_digest(case, bundle['sources'])
        review = _review(case, scope, artifact_bytes)
        if review is not None:
            reviews[case['id']] = dict(reviewer=review['reviewer'], method=review['method'],
                                      artifact=copy.deepcopy(artifacts[case['review_artifact_id']]))
        cases.append(dict(copy.deepcopy(case), scope_sha256=scope, family=policy['category_to_family'][category]))
    components, conflicts, edges = _components(cases, bundle['links'], sources, artifacts)
    counts = {state: sum(c['decidability'] == state for c in cases) for state in sorted(STATES)}
    counts.update(cases=len(cases), missing_world_truth=sum(c['world_truth'] is None for c in cases),
                  missing_project=sum(c['project_key'] is None for c in cases),
                  unlocated_targets=sum(not c['operations'] for c in cases))
    return dict(schema='evidence-reference-audit-v1', reference_sha256=digest(bundle),
        assessment_kind='artifact_integrity_and_declared_review_only', counts=counts,
        families=families, family_counts=dict(sorted(Counter(c['family'] for c in cases).items())),
        missing_families=sorted(set(families) - {c['family'] for c in cases}),
        cases=cases, reviews=reviews, components=components, split_conflicts=conflicts, lineage_edges=edges,
        files_verified=len(sources) + len(artifacts), semantic_truth_verified=False,
        reviewer_independence_verified=False, project_independence_verified=False,
        eligible_for_training=False, eligible_for_full_run=False,
        unverified_criteria=['independent_semantic_adjudication', 'reviewer_identity_and_blindness',
            'project_provenance_and_near_clone_completeness', 'inference_input_annotation_leakage_review',
            'balanced_cross_project_quality_validation'])
