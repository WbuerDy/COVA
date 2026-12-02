#!/usr/bin/env python3
"""Freeze source-bound evidence episodes from an explicit dedup admission file.

Static mode freezes auxiliary source-proposition diagnostics. Completion mode
freezes controlled evidence organization and actual retrieval episodes. Packet
mode prepares source evidence for an independent verifier. These tasks do not
assert whole-contract vulnerability truth. No model is loaded or trained.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import importlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts import script_sources
from contract_evidence.common.paths import package_sources
from contract_evidence.learning.evidence_rl import assign_case_splits, build_episodes, validate_annotation
from contract_evidence.data.public_corpus import fingerprint


# Conservative exact identifiers: ambiguous expressions require separate review.
# This gate preserves the source license and never substitutes an artifact license.
OPEN_SOURCE_LICENSES = frozenset({
    'MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'Unlicense',
    'CC0-1.0', 'MPL-2.0', 'GPL-2.0', 'GPL-2.0-only', 'GPL-2.0-or-later',
    'GPL-3.0', 'GPL-3.0-only', 'GPL-3.0-or-later', 'LGPL-2.1-only',
    'LGPL-2.1-or-later', 'LGPL-3.0-only', 'LGPL-3.0-or-later',
    'AGPL-3.0-only', 'AGPL-3.0-or-later',
})
GROUP_FIELDS = ('project_id', 'project_group', 'clone_group', 'source_sha256')
PROVENANCE_FIELDS = ('source_id', 'project_id', 'project_group', 'clone_group',
                     'project_keys', 'license', 'license_basis', 'repository_url',
                     'repository_path', 'revision', 'source_url')
SPLITS = ('train', 'validation', 'test')


def _sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def _path(root, value):
    return (root / value).resolve()


def _read(path):
    raw = path.read_bytes()
    return raw, dict(path=str(path), sha256=_sha256(raw), bytes=len(raw))


def _nonempty(value, name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f'Nonempty {name} required')
    return value


def _validate_groups(cases):
    """Refuse admission metadata that could separate projects or repair twins."""
    owners = defaultdict(dict)
    for case in cases:
        group = _nonempty(case.get('split_group'), 'admitted split_group')
        for field in GROUP_FIELDS:
            value = _nonempty(case.get(field), f'admitted {field}')
            previous = owners[field].setdefault(value, group)
            if previous != group:
                raise ValueError(f'Inconsistent split_group for admitted {field} {value!r}')
        keys = case.get('project_keys', [])
        if not isinstance(keys, list):
            raise ValueError('admitted project_keys must be a list')
        for key in keys:
            _nonempty(key, 'admitted project key')
            if owners['project_keys'].setdefault(key, group) != group:
                raise ValueError(f'Inconsistent split_group for admitted project key {key!r}')


def _exposure_reasons(document):
    if not isinstance(document, dict) or not isinstance(document.get('recommended_quarantine_cases'), list):
        raise ValueError('Exposure audit requires recommended_quarantine_cases list')
    reasons = {}
    details = {case.get('case_id'): case for case in document.get('cases', [])
               if isinstance(case, dict)}
    for item in document['recommended_quarantine_cases']:
        if isinstance(item, str):
            identity = item
            reason = details.get(identity, {}).get('quarantine_reasons') or 'recommended quarantine in prior-exposure audit'
        elif isinstance(item, dict):
            identity = item.get('case_id')
            reason = item.get('reason', item.get('reasons', 'recommended quarantine in prior-exposure audit'))
        else:
            raise ValueError('Exposure quarantine entries require case_id')
        if not isinstance(reason, str):
            reason = json.dumps(reason, ensure_ascii=False, sort_keys=True)
        _nonempty(identity, 'exposure quarantine case_id')
        reasons[identity] = 'prior_exposure: ' + reason
    return reasons


def _counts(cases, rows):
    counts = dict(cases=len(cases), episodes=len(rows),
                projects=len({case['project_id'] for case in cases}),
                project_groups=len({case['project_group'] for case in cases}),
                clone_groups=len({case['clone_group'] for case in cases}),
                split_groups=len({case['split_group'] for case in cases}),
                sources=len({case['source_record_id'] for case in cases}),
                family_case_counts=dict(sorted(Counter(case['family'] for case in cases).items())),
                family_episode_counts=dict(sorted(Counter(row['family'] for row in rows).items())))
    if rows and 'variant' in rows[0]:
        counts['variant_counts'] = dict(sorted(Counter(row['variant'] for row in rows).items()))
    else:
        counts['assessment_counts'] = dict(sorted(Counter(row['target_action']['assessment'] for row in rows).items()))
    return counts


def prepare_dataset(*, root, annotations, admitted, coverage, output, seed=42,
                    exposure_audit=None, task_mode='static'):
    """Validate every annotation, quarantine disallowed cases, then freeze once.

    Identity/hash/quote errors abort the whole freeze. License and prior-exposure
    exclusions remain explicit rejected cases, with their original source data.
    """
    root = Path(root).resolve()
    if task_mode not in ('static', 'completion', 'packet'):
        raise ValueError('task_mode must be static, completion or packet')
    output = _path(root, output)
    if output.exists():
        raise ValueError(f'Refusing to overwrite existing output directory: {output}')
    if not annotations:
        raise ValueError('At least one annotations input required')
    admitted_raw, admitted_receipt = _read(_path(root, admitted))
    admitted_by_id = {}
    for number, line in enumerate(admitted_raw.decode('utf-8').splitlines(), 1):
        if not line.strip():
            continue
        record = json.loads(line)
        identity = _nonempty(record.get('id'), f'admitted id on line {number}')
        if identity in admitted_by_id:
            raise ValueError(f'Duplicate admitted id: {identity}')
        admitted_by_id[identity] = record
    admitted_receipt['records'] = len(admitted_by_id)

    cases, annotation_receipts, case_ids = [], [], set()
    for filename in annotations:
        raw, receipt = _read(_path(root, filename))
        document = json.loads(raw)
        these = document.get('cases') if isinstance(document, dict) else document
        if not isinstance(these, list) or not these:
            raise ValueError('Each annotations input requires a nonempty cases list')
        receipt['cases'] = len(these)
        annotation_receipts.append(receipt)
        for original in these:
            case = dict(original)
            identity = _nonempty(case.get('case_id'), 'annotation case_id')
            if identity in case_ids:
                raise ValueError(f'Duplicate case_id: {identity}')
            case_ids.add(identity)
            source_id = _nonempty(case.get('source_record_id'), 'annotation source_record_id')
            if source_id not in admitted_by_id:
                raise ValueError(f'Case {identity}: source_record_id is not admitted: {source_id}')
            record = admitted_by_id[source_id]
            if case.get('source_path') != record.get('source_path'):
                raise ValueError(f'Case {identity}: source path differs from admitted source path')
            source_hash = record.get('source_sha256', record.get('sha256'))
            if (not isinstance(source_hash, str) or not re.fullmatch('[0-9a-f]{64}', source_hash)
                    or case.get('source_sha256') != source_hash
                    or record.get('sha256', source_hash) != source_hash):
                raise ValueError(f'Case {identity}: source hash differs from admitted source hash')
            # The admission file owns current project/clone metadata; annotations
            # made before the final dedup pass may legitimately contain old groups.
            for key in ('split_group',) + PROVENANCE_FIELDS:
                if key in record:
                    case[key] = record[key]
                else:
                    case.pop(key, None)
            _nonempty(case.get('family'), 'annotation family')
            try:
                source = validate_annotation(case, root)
            except (ValueError, KeyError, TypeError, OSError) as error:
                raise ValueError(f'Case {identity}: {error}') from error
            case['_source_token_count'] = fingerprint(source)['token_count']
            if not case['_source_token_count']:
                raise ValueError(f'Case {identity}: empty/comment-only episode source')
            spdx = re.findall(r'^\s*(?://|/\*|\*)\s*SPDX-License-Identifier:\s*([^\r\n*]+)',
                              source, flags=re.MULTILINE)
            case['_source_spdx'] = sorted(set(value.strip() for value in spdx))
            cases.append(case)
    _validate_groups(cases)

    coverage_raw, coverage_receipt = _read(_path(root, coverage))
    coverage_document = json.loads(coverage_raw)
    try:
        legacy_counts = coverage_document['datasets']['smartbugs_curated']['family_annotation_counts']
    except (KeyError, TypeError) as error:
        raise ValueError('Coverage report requires explicit smartbugs_curated family_annotation_counts') from error
    if not isinstance(legacy_counts, dict) or len(legacy_counts) != 9:
        raise ValueError('Coverage report must explicitly enumerate the nine legacy families')
    legacy_families = sorted(legacy_counts)

    exposure, exposure_receipt, exposed_groups = {}, None, defaultdict(list)
    if exposure_audit is not None:
        raw, exposure_receipt = _read(_path(root, exposure_audit))
        audit_document = json.loads(raw)
        exposure = _exposure_reasons(audit_document)
        expected_admitted = audit_document.get('dedup_admitted_input')
        if expected_admitted is not None and expected_admitted.get('sha256') != admitted_receipt['sha256']:
            raise ValueError('Exposure audit is bound to a different admitted input hash')
        expected_annotations = audit_document.get('annotation_inputs')
        if expected_annotations is not None:
            audited_hashes = {item.get('sha256') for item in expected_annotations}
            if any(item['sha256'] not in audited_hashes for item in annotation_receipts):
                raise ValueError('Exposure audit is bound to different annotation input hashes')
        audit_cases = {case.get('case_id'): case for case in audit_document.get('cases', [])
                       if isinstance(case, dict)}
        current_cases = {case['case_id']: case for case in cases}
        for identity in exposure:
            anchor = audit_cases.get(identity, current_cases.get(identity))
            if not anchor or anchor.get('source_record_id') not in admitted_by_id:
                raise ValueError(f'Exposure audit quarantine anchor cannot be resolved: {identity}')
            record = admitted_by_id[anchor['source_record_id']]
            if anchor.get('source_sha256', record.get('source_sha256')) != record.get('source_sha256'):
                raise ValueError(f'Exposure audit quarantine anchor has stale source hash: {identity}')
            if identity in current_cases and anchor['source_record_id'] != current_cases[identity]['source_record_id']:
                raise ValueError(f'Exposure audit quarantine anchor source differs: {identity}')
            group = _nonempty(record.get('split_group'), 'exposure audit admitted split_group')
            exposed_groups[group].append(identity)

    accepted, rejected = [], []
    for case in cases:
        reasons = []
        license_id = case.get('license')
        if license_id not in OPEN_SOURCE_LICENSES:
            reasons.append('license_not_in_explicit_open_source_allowlist')
        elif case['_source_spdx'] != [license_id]:
            reasons.append('license_not_unambiguously_bound_to_source_spdx')
        if case['case_id'] in exposure:
            reasons.append(exposure[case['case_id']])
        elif case['split_group'] in exposed_groups:
            reasons.append('prior_exposure_group: ' + ', '.join(sorted(exposed_groups[case['split_group']])))
        if reasons:
            rejected.append(dict(case_id=case['case_id'], source_record_id=case['source_record_id'],
                                 source_path=case['source_path'], source_sha256=case['source_sha256'],
                                 project_id=case['project_id'], split_group=case['split_group'],
                                 license=license_id, source_spdx=case['_source_spdx'], reasons=reasons))
        else:
            accepted.append(case)
    assigned = assign_case_splits(accepted, seed=seed)
    environment_name = ('contract_evidence.learning.evidence_completion' if task_mode in ('completion','packet')
                        else 'contract_evidence.learning.evidence_rl')
    environment = importlib.import_module(environment_name)
    if task_mode=='packet':
        episode_builder=environment.build_packet_episodes
    else:
        episode_builder=environment.build_completion_episodes if task_mode=='completion' else build_episodes
    rows = {split: [] for split in SPLITS}
    seen_episodes = set()
    packet_protocol = None
    for case in sorted(accepted, key=lambda value: value['case_id']):
        split = assigned[case['case_id']]
        for episode in episode_builder(case, root=root, split=split,
                                       split_group=case['split_group'], seed=seed):
            if episode['episode_id'] in seen_episodes:
                raise ValueError('Episode identity collision')
            if task_mode=='packet':
                protocol=episode.get('reward_version')
                if protocol not in ('source_packet_v3','source_packet_v4'):
                    raise ValueError('Packet episodes must declare source_packet_v3 or source_packet_v4')
                if packet_protocol is not None and protocol!=packet_protocol:
                    raise ValueError('Every episode must declare the same packet protocol')
                packet_protocol=protocol
            seen_episodes.add(episode['episode_id'])
            episode['provenance'].update({key: case[key] for key in PROVENANCE_FIELDS if key in case})
            rows[split].append(episode)
    payloads = {split: ''.join(json.dumps(row, ensure_ascii=False, sort_keys=True)+'\n'
                              for row in rows[split]).encode('utf-8') for split in SPLITS}
    all_rows = [row for split in SPLITS for row in rows[split]]
    family_cases = Counter(case['family'] for case in accepted)
    split_counts = {split: _counts([case for case in accepted if assigned[case['case_id']] == split],
                                  rows[split]) for split in SPLITS}
    implementation_paths = {*package_sources(), *script_sources(), Path(__file__).resolve(), Path(environment.__file__).resolve(),
                            Path(sys.modules[validate_annotation.__module__].__file__).resolve(),
                            Path(sys.modules[fingerprint.__module__].__file__).resolve(),
                            Path(importlib.import_module('contract_evidence.learning.small_model_schema').__file__).resolve()}
    implementation_receipts = [_read(path)[1] for path in sorted(implementation_paths)]
    manifest = dict(
        schema=(f'elsa-frozen-source-packets-{packet_protocol.rsplit("_",1)[-1]}' if task_mode=='packet' else
                'elsa-frozen-evidence-completion-episodes-v1' if task_mode == 'completion'
                else 'elsa-frozen-source-evidence-episodes-v1'),
        created_utc=datetime.now(timezone.utc).isoformat(), seed=seed, task_mode=task_mode,
        scope=('Source evidence packets for an independent verifier, not a final vulnerability decision. Guard source is required; every relation needs its reviewed support; valid alternative support hypergraphs may connect the packet, and genuinely unavailable evidence retains provable components. No query-cost objective.'
               if task_mode=='packet' else
               'Controlled multi-decision source-evidence organization and actual retrieval from withheld context; no query-cost objective or whole-contract vulnerability labels.'
               if task_mode == 'completion' else
               'Auxiliary narrow source-proposition relation diagnostic; no whole-contract vulnerability labels or validated final RL objective.'),
        implementation_files=implementation_receipts,
        inputs=dict(admitted=admitted_receipt, annotations=annotation_receipts,
                    coverage=coverage_receipt, exposure_audit=exposure_receipt),
        counts=_counts(accepted, all_rows), annotated_cases=len(cases),
        rejected_cases=sorted(rejected, key=lambda case: case['case_id']),
        split_counts=split_counts,
        outputs={split: dict(path=f'{split}.jsonl', sha256=_sha256(payloads[split]),
                             episodes=len(rows[split])) for split in SPLITS},
        sources=[dict(source_record_id=case['source_record_id'], source_path=case['source_path'],
                      source_sha256=case['source_sha256'], lexical_token_count=case['_source_token_count'],
                      **{key:case[key] for key in PROVENANCE_FIELDS if key in case})
                 for case in sorted({case['source_record_id']:case for case in accepted}.values(),
                                    key=lambda case:case['source_record_id'])],
        case_assignments=[dict(case_id=case['case_id'], source_record_id=case['source_record_id'],
                               family=case['family'], split=assigned[case['case_id']],
                               split_group=case['split_group'], project_id=case['project_id'],
                               project_group=case['project_group'], clone_group=case['clone_group'])
                          for case in sorted(accepted, key=lambda case:case['case_id'])],
        coverage=dict(legacy_families=legacy_families,
                      missing_legacy_families=[family for family in legacy_families if not family_cases[family]],
                      missing_legacy_families_by_split={split:[family for family in legacy_families
                          if not split_counts[split]['family_case_counts'].get(family)] for split in SPLITS},
                      existing_annotation_counts=coverage_document['datasets'],
                      historical_submechanisms='Historical OTHER remains mixed; no short-address or uninitialized-storage coverage inferred.',
                      limits=coverage_document.get('limits', []),
                      scope='Family counts route evidence mechanisms; they do not verify vulnerability or exploit coverage.'),
        policy_context=f'Only {environment_name}.build_messages is policy input; labels, targets, licenses and provenance remain outside it.',
        license_policy=dict(allowed_identifiers=sorted(OPEN_SOURCE_LICENSES),
                            source_binding='Exact single SPDX identifier in the source; artifact-level license is never substituted.'),
        audit_unmatched_quarantine_case_ids=sorted(set(exposure)-case_ids),
        historical_admission=dict(training_eligibility_asserted=False,
            recorded_zero_token_source_ids=sorted(record['id'] for record in admitted_by_id.values()
                                                  if record.get('token_count') == 0),
            current_episode_source_nonempty_check=True),
        limits=['Historical dedup admission does not assert training eligibility; current episode sources are independently checked for nonempty lexical source tokens, exact source binding, license and observed prior exposure.',
                'Historical admitted records with token_count=0 are enumerated separately; original admission files and hashes are preserved.',
                'Source-project resolution and lexical clone matching do not prove semantic independence or exhaustive prior-model non-exposure.'],
        training_executed=False,
    )
    if task_mode=='packet':
        manifest.update(protocol=packet_protocol,
            metric_comparability=f'Packet completion uses {packet_protocol}; do not directly compare exact with the canonical source_completion_v2 protocol in completion-pilot-v4.')
        if packet_protocol=='source_packet_v4':
            manifest['metric_comparability']+=' Adjudication-aware source_packet_v4 also changes reward verification relative to source_packet_v3; pending source triples are not negative training labels.'
            manifest['relation_adjudication']=dict(
                unlisted_relation_meaning='Well-typed source triples outside both reviewed inventories are pending independent source adjudication, not source-falsified merely because absent from the finite reviewed inventory.',
                unlisted_terminal_reward=dict(reward_verified=False,requires_adjudication=True,reward=0.0),
                unverified_group_policy='skip_entire_grpo_group',
                negative_witness_policy=dict(all_supports_actually_visible=True,
                    actor_selection_required=False,unseen_negative_witness='pending_adjudication'),
                counts=dict(
                    annotated_allowed_relations=sum(len(case.get('allowed_relations',[])) for case in cases),
                    annotated_rejected_relations=sum(len(case.get('rejected_relations',[])) for case in cases),
                    eligible_allowed_relations=sum(len(case.get('allowed_relations',[])) for case in accepted),
                    eligible_rejected_relations=sum(len(case.get('rejected_relations',[])) for case in accepted),
                    episode_allowed_relation_entries=sum(len(row.get('allowed_relations',[])) for row in all_rows),
                    episode_rejected_relation_entries=sum(len(row.get('rejected_relations',[])) for row in all_rows)))
    # Every gate runs before creating the new immutable output directory.
    output.mkdir(parents=True, exist_ok=False)
    for split in SPLITS:
        (output / f'{split}.jsonl').write_bytes(payloads[split])
    (output/'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2)+'\n', encoding='utf-8')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path('.'))
    parser.add_argument('--annotations', type=Path, action='append', required=True)
    parser.add_argument('--admitted', type=Path, required=True)
    parser.add_argument('--coverage', type=Path, required=True)
    parser.add_argument('--exposure-audit', type=Path)
    parser.add_argument('--task-mode', choices=('static','completion','packet'), default='static')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--seed', type=int, default=42)
    args = parser.parse_args()
    try:
        manifest = prepare_dataset(**vars(args))
    except (ValueError, OSError) as error:
        parser.exit(1, f'{error}\n')
    print(json.dumps(dict(output=str(args.output), task_mode=args.task_mode, counts=manifest['counts'],
                          rejected_cases=len(manifest['rejected_cases']),
                          missing_legacy_families=manifest['coverage']['missing_legacy_families']),
                     ensure_ascii=False, sort_keys=True))


if __name__ == '__main__':
    main()
