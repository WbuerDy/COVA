"""Read-only readiness diagnostics for frozen candidate-training corpora.

Candidate annotations are not independently verified risk/protection/unknown
supervision. This version can diagnose deficits, but cannot certify a new
evidence corpus: its independent supervision verifier does not exist yet.
"""
from collections import Counter
import json
from pathlib import Path

from contract_evidence.common.hashing import bytes_digest as _sha256
from contract_evidence.common.taxonomy import SMARTBUGS_LEGACY_UNION_FAMILY_POLICY, family_policy_metadata


POLICY = family_policy_metadata(SMARTBUGS_LEGACY_UNION_FAMILY_POLICY)
FAMILY_MAP = POLICY['category_to_family']
FAMILIES = tuple(sorted({FAMILY_MAP[label] for label in POLICY['target_labels']}))
UNSUPPORTED_CRITERIA = [
    'independent_supervision_verification',
    'source_ast_operation_and_relation_verification',
    'base_case_and_repair_pair_identity',
    'project_commit_and_near_clone_independence',
    'prior_development_and_confirmation_exclusion',
    'real_audit_and_repair_fraction',
    'per_epoch_exposure_weights_and_repeat_limits',
    'evidence_preserving_slices_and_input_leakage_review',
    'stratified_human_annotation_review',
]


def _json(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f'duplicate JSON key: {key}')
            result[key] = value
        return result

    def nonfinite(value):
        raise ValueError(f'nonfinite JSON value: {value}')

    return json.loads(data, object_pairs_hook=unique, parse_constant=nonfinite)


def _count_rows(rows, split):
    categories = Counter()
    family_rows = Counter()
    groups, sources, raw_source_claims, projects = set(), set(), set(), set()
    annotation_sources, provenance_notes = Counter(), Counter()
    family_projects = {family: set() for family in FAMILIES}
    family_groups = {family: set() for family in FAMILIES}
    missing_project = missing_group = empty = source_hashes = message_hashes = 0
    ids = set()
    for index, row in enumerate(rows, 1):
        where = f'{split} row {index}'
        if not isinstance(row, dict) or not isinstance(row.get('id'), str) or not row['id']:
            raise ValueError(f'{where}: missing row identity')
        if row['id'] in ids:
            raise ValueError(f'{where}: duplicate row identity')
        ids.add(row['id'])
        source, targets, messages = row.get('source'), row.get('targets'), row.get('messages')
        if (not isinstance(source, str) or not source.strip() or not isinstance(targets, list)
                or not isinstance(messages, list) or not messages
                or not isinstance(messages[-1], dict) or messages[-1].get('role') != 'assistant'):
            raise ValueError(f'{where}: unsupported candidate row shape')
        if _json(messages[-1].get('content', '')) != {'candidates': targets}:
            raise ValueError(f'{where}: assistant target mismatch')
        start = row.get('start_line')
        if type(start) is not int or start < 1 or not isinstance(row.get('filename'), str):
            raise ValueError(f'{where}: invalid source location')
        row_families = set()
        for target in targets:
            if (not isinstance(target, dict) or not isinstance(target.get('category'), str)
                    or not target['category'] or target.get('file') != row['filename']
                    or type(target.get('start_line')) is not int
                    or type(target.get('end_line')) is not int
                    or not start <= target['start_line'] <= target['end_line'] < start + len(source.splitlines())
                    or not isinstance(target.get('question'), str) or not target['question'].strip()):
                raise ValueError(f'{where}: invalid or out-of-window candidate target')
            category = target['category']
            categories[category] += 1
            family = FAMILY_MAP.get(category)
            if family in FAMILIES:
                row_families.add(family)
        family_rows.update(row_families)
        empty += not targets
        source_digest = _sha256(source.encode())
        sources.add(source_digest)
        provenance = row.get('provenance', {})
        if not isinstance(provenance, dict):
            raise ValueError(f'{where}: invalid provenance object')
        if 'visible_source_sha256' in provenance:
            if provenance['visible_source_sha256'] != source_digest:
                raise ValueError(f'{where}: visible source hash mismatch')
            source_hashes += 1
        if 'messages_sha256' in provenance:
            data = json.dumps(messages, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
            if provenance['messages_sha256'] != _sha256(data.encode()):
                raise ValueError(f'{where}: messages hash mismatch')
            message_hashes += 1
        raw_digest = provenance.get('raw_source_sha256')
        if isinstance(raw_digest, str) and raw_digest:
            raw_source_claims.add(raw_digest)
        group = row.get('group_id')
        if isinstance(group, str) and group:
            groups.add(group)
            for family in row_families:
                family_groups[family].add(group)
        else:
            missing_group += 1
        findings = provenance.get('supporting_findings', [])
        if not isinstance(findings, list) or any(not isinstance(f, dict) for f in findings):
            raise ValueError(f'{where}: invalid supporting findings')
        row_projects = set()
        for finding in findings:
            annotation_sources[str(finding.get('annotation_source_type', 'unknown'))] += 1
            provenance_notes[str(finding.get('project_provenance', 'unknown'))] += 1
            project = finding.get('project_key')
            if isinstance(project, str) and project:
                row_projects.add(project)
                target = finding.get('target')
                if isinstance(target, dict) and target in targets:
                    family = FAMILY_MAP.get(target['category'])
                    if family in FAMILIES:
                        family_projects[family].add(project)
        projects.update(row_projects)
        missing_project += not row_projects

    families = {}
    for family in FAMILIES:
        count = sum(count for label, count in categories.items() if FAMILY_MAP.get(label) == family)
        families[family] = dict(annotated_targets=count, rows=family_rows[family],
                                declared_project_keys=sorted(family_projects[family]),
                                declared_group_count=len(family_groups[family]))
    families['historical_other']['native_submechanisms'] = {
        'SWC-109': categories['SWC-109'], 'short_address': categories['short_address'],
        'unresolved_legacy_other': categories['benchmark_other'],
    }
    summary = dict(
        rows=len(rows), annotated_targets=sum(categories.values()),
        category_counts=dict(sorted(categories.items())), families=families,
        unmapped_category_counts={k: v for k, v in sorted(categories.items()) if k not in FAMILY_MAP},
        empty_candidate_rows=empty, positive_candidate_only=bool(rows) and empty == 0,
        task_coverage=dict(candidate=len(rows), evidence=0, gap=0),
        verified_states=dict(risk=0, protection=0, unknown=0),
        provenance=dict(
            visible_source_count=len(sources), declared_full_source_digest_count=len(raw_source_claims),
            declared_group_count=len(groups), rows_without_group_id=missing_group,
            declared_project_keys=sorted(projects), rows_without_project_metadata=missing_project,
            verified_independent_projects=0, annotation_source_counts=dict(sorted(annotation_sources.items())),
            project_provenance_notes=dict(sorted(provenance_notes.items())),
        ),
        row_hashes=dict(visible_source_verified=source_hashes, messages_verified=message_hashes,
                        visible_source_missing=len(rows) - source_hashes,
                        messages_missing=len(rows) - message_hashes),
    )
    return summary, dict(row_ids=ids, declared_group_ids=groups, visible_source_hashes=sources)


def audit_corpus(directory):
    """Inspect manifest-frozen rows without reading model predictions or writing data.

    Integrity violations raise ValueError. A successful audit can still report
    training_ready=false; successful execution is not training qualification.
    Manifest summaries are crosschecks only and never substitute for rows.
    """
    directory = Path(directory)
    manifest_bytes = (directory / 'manifest.json').read_bytes()
    manifest = _json(manifest_bytes)
    if not isinstance(manifest, dict) or not isinstance(manifest.get('outputs'), dict):
        raise ValueError('manifest must declare frozen split outputs')
    outputs = manifest['outputs']
    if 'train' not in outputs:
        raise ValueError('manifest must declare train output hash')
    summaries, hashes, identities, mismatches = {}, {}, {}, []
    for split in ('train', 'validation', 'test'):
        path = directory / f'{split}.jsonl'
        if split not in outputs and not path.exists():
            continue
        expected = outputs.get(split)
        if not isinstance(expected, dict) or not isinstance(expected.get('sha256'), str):
            raise ValueError(f'{split}: manifest output hash missing')
        data = path.read_bytes()
        actual = _sha256(data)
        if actual != expected['sha256']:
            raise ValueError(f'{split}: output hash mismatch')
        hashes[split] = dict(sha256=actual, verified=True)
        rows = [_json(line) for line in data.decode('utf-8').splitlines() if line.strip()]
        summary, identity = _count_rows(rows, split)
        summaries[split], identities[split] = summary, identity
        for field, observed in [('counts', len(rows)), ('category_counts', summary['category_counts'])]:
            declared = manifest.get(field, {})
            if isinstance(declared, dict) and split in declared and declared[split] != observed:
                mismatches.append(dict(field=f'{field}.{split}', declared=declared[split], observed=observed))
    train = summaries['train']
    missing = [family for family in FAMILIES if train['families'][family]['annotated_targets'] == 0]
    total = train['annotated_targets']
    shares = {family: train['families'][family]['annotated_targets'] / total if total else 0.0
              for family in FAMILIES}
    balanced = bool(total) and not train['unmapped_category_counts'] and all(
        0.9 / 9 <= share <= 1.1 / 9 for share in shares.values())
    overlap = {}
    for field in ('row_ids', 'declared_group_ids', 'visible_source_hashes'):
        seen, repeated = set(), set()
        for identity in identities.values():
            repeated.update(seen & identity[field])
            seen.update(identity[field])
        overlap[field] = sorted(repeated)
    deficits = []

    def deficit(code, detail):
        deficits.append(dict(code=code, detail=detail))

    if not train['rows']:
        deficit('empty_training_split', 'No training rows.')
    if missing:
        deficit('missing_families', missing)
    if not balanced:
        deficit('candidate_target_imbalance', 'Observed annotation shares are outside 1/9 ±10%; these are not sampler exposure weights.')
    if train['unmapped_category_counts']:
        deficit('unmapped_categories', train['unmapped_category_counts'])
    if train['positive_candidate_only']:
        deficit('positive_only_candidate_annotations', 'Every training row has candidate targets; this is not verified vulnerability gold.')
    other = train['families']['historical_other']
    if not other['annotated_targets'] or any(
            other['native_submechanisms'][label] < 0.25 * other['annotated_targets']
            for label in ('SWC-109', 'short_address')):
        deficit('other_native_submechanism_coverage', 'SWC-109 and short_address must each supply at least 25% of OTHER; mixed legacy labels do not establish either subtype.')
    if mismatches:
        deficit('manifest_aggregate_mismatch', mismatches)
    if any(overlap.values()):
        deficit('observed_split_overlap', overlap)
    if train['row_hashes']['visible_source_missing'] or train['row_hashes']['messages_missing']:
        deficit('row_digest_metadata_missing', train['row_hashes'])
    deficit('evidence_supervision_missing', 'No validated evidence-organization supervision in the candidate output schema.')
    deficit('gap_supervision_missing', 'No validated gap-diagnosis/planning supervision in the candidate output schema.')
    deficit('verified_state_supervision_missing', 'Candidate annotations, empty candidates, and unverifiable row/manifest claims establish no independently verified risk, mechanism-protection, or unknown examples.')
    deficit('base_case_quotas_unproven', 'The proposed per-family 100 risk / 100 protection base cases and 50 derived unknown tasks cannot be certified from candidate windows.')
    deficit('project_independence_unproven', 'Declared clone groups or report/project keys do not prove the required independent projects, revisions, or per-project share limits.')
    deficit('unsupported_qualification_criteria', UNSUPPORTED_CRITERIA)
    return dict(
        schema='elsa-evidence-training-readiness-v1',
        assessment_kind='frozen_candidate_corpus_readiness_diagnostic',
        data_directory=str(directory.resolve()), training_ready=False,
        eligible_for_training=False, eligible_for_full_run=False,
        objective='quality_first', cost_gate_enabled=False,
        quality_qualification=dict(status='not_assessed', model_run_performed=False,
                                   note='This audit is not training, model performance, or G1/G2 confirmation.'),
        input_schema=manifest.get('schema'), legacy_training_ready_claim=manifest.get('training_ready'),
        family_policy=POLICY['id'], splits=summaries, missing_families=missing,
        observed_target_balance=dict(within_tolerance=balanced, family_shares=shares,
                                     basis='train candidate annotation targets, not independent base cases or sampling exposure'),
        integrity=dict(manifest_sha256=_sha256(manifest_bytes), output_hashes=hashes,
                       aggregate_mismatches=mismatches,
                       scope='Manifest bytes fingerprinted; declared split hashes and available visible-source/message digests verified. Upstream inputs, full sources, tokenizer and implementation hashes are not verified.'),
        split_overlap=overlap, deficits=deficits, unsupported_criteria=UNSUPPORTED_CRITERIA,
        limitations=[
            'Only candidate-row supervision is supported; arbitrary evidence/gap/state fields are not independently verified or counted.',
            'A report/project key is metadata, not verified project independence. Corpus repository and contract names do not fill unknown project provenance.',
            'Full-source digest counts are declared identities only; visible windows cannot verify a full source or the context omitted by slicing.',
            'No warnings, empty candidate list, unlabeled windows, compile failures, or self-declared verified flags establish mechanism-specific negatives.',
            'Candidate source spans and output equality are checked; AST identity, operation semantics and independent label correctness are not.',
            'All existing splits are inspected for integrity and diagnostic overlap; held-out rows never fill train counts and are not new confirmation data.',
            'Observed annotation balance does not prove effective multi-task sampling or the proposed 20/50/30 task and 40/40/20 evidence-state exposure ratios.',
            'This diagnostic deliberately cannot return training_ready=true until unsupported evidence qualification criteria have independent validators.',
        ],
    )
