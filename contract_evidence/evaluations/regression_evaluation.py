"""Offline protected-set comparisons; never imported by inference code."""
from contract_evidence.baselines.direct_baseline import source_material_sha256
from contract_evidence.common.schema import digest
from contract_evidence.common.taxonomy import family_policy_metadata

SET_NAMES = ('exact_report', 'detected_family', 'principal_correct')


def regression_snapshot(records, labels, family_policy, report, principal, terminal_ids):
    """Bind comparable source/truth/taxonomy identities and observed terminal sets."""
    identities = {r['id']: dict(source=source_material_sha256(r),
                               truth=sorted(r.get('truth_labels', [r.get('truth')]))) for r in records}
    if len(identities) != len(records):
        raise ValueError('Duplicate regression record IDs')
    terminal = set(terminal_ids)
    if not terminal <= set(identities):
        raise ValueError('Unexpected terminal regression IDs')
    details = report['family_metrics']['per_sample']
    selected = principal['stage_coverage']['per_sample']
    return dict(schema='protected-family-sets-v1', sample_ids=sorted(identities),
        terminal_ids=sorted(terminal),
        identity=dict(records=digest(identities), labels=digest(labels),
                      taxonomy=digest(family_policy_metadata(family_policy))),
        sets=dict(exact_report=sorted(r['id'] for r in details if r['id'] in terminal and r['bucket']=='TP'),
                  detected_family=sorted(r['id'] for r in details if r['id'] in terminal and not r['missing_categories']),
                  principal_correct=sorted(r['id'] for r in selected if r['id'] in terminal and r['selected_truth_hit'])))


def compare_regressions(reference, candidate):
    """Gains cannot offset lost protected IDs; unpaired/nonterminal IDs are pending."""
    before, after = reference['regression_snapshot'], candidate['regression_snapshot']
    if before['identity'] != after['identity'] or before['sample_ids'] != after['sample_ids']:
        raise ValueError('Regression source/truth, labels or taxonomy identity mismatch')
    ids = set(before['sample_ids'])
    base_terminal, terminal = set(before['terminal_ids']), set(after['terminal_ids'])
    pending = ids - (base_terminal & terminal)
    sets = {}
    for name in SET_NAMES:
        old, new = set(before['sets'][name]), set(after['sets'][name])
        lost = (old - new) & terminal
        sets[name] = dict(reference_count=len(old), candidate_count=len(new),
            retained_ids=sorted(old & new), lost_ids=sorted(lost), new_ids=sorted((new-old) & base_terminal),
            pending_ids=sorted(old-terminal))
    acceptance = 'pending' if pending else 'failed' if any(s['lost_ids'] for s in sets.values()) else 'passed'
    per_family = {}
    base_metrics, new_metrics = reference['family_metrics'], candidate['family_metrics']
    for family in base_metrics['standard_metrics']['macro_labels']:
        old = base_metrics['standard_metrics']['per_class'][family]
        new = new_metrics['standard_metrics']['per_class'][family]
        before_hits, after_hits = (
            {r['id'] for r in metrics['per_sample'] if r['id'] in completed
             and family in r['truth_categories'] and family in r['reported_categories']}
            for metrics, completed in ((base_metrics, base_terminal), (new_metrics, terminal)))
        per_family[family] = dict(reference=old, candidate=new,
            delta={key: new[key]-old[key] for key in ('true_positives', 'false_positives',
                'false_negatives', 'precision', 'recall', 'f1')},
            retained_detection_ids=sorted(before_hits & after_hits),
            lost_detection_ids=sorted((before_hits-after_hits) & terminal),
            new_detection_ids=sorted((after_hits-before_hits) & base_terminal))
    return dict(schema='protected-family-regression-v1', samples=len(ids), acceptance=acceptance,
        complete=not pending, pending_ids=sorted(pending), protected_sets=sets, per_family=per_family,
        interpretation='Three independent protected ID sets; aggregate gains cannot cancel losses. '
                       'Terminal failures and abstentions remain scored; missing or nonterminal results keep acceptance pending.')
