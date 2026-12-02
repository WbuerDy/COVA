"""Whole-source taxonomy questions when analyzer findings cannot define a scope.

These are review questions, never synthetic analyzer reports. Every supplied
file is shown verbatim, including guards and library implementations. Existing
source-derived unknowns remain explicit and never become safety evidence.
"""
import copy

from contract_evidence.source.context import build_program_source_facts
from contract_evidence.common.schema import digest


INSTRUCTION = (
    ' Candidates marked origin=source_review are whole-program category review QUESTIONS, '
    'not analyzer findings. Other candidates retain their grounded analyzer hypotheses. '
    'For category questions, review every supplied source snapshot for the stated category. '
    'If no operation relevant to that category exists anywhere in the complete provided source '
    'and no decisive external definition is missing, refute the question and identify the scope. '
    'Absence of the relevant operation in inspected code is different from tool silence. '
    'Do not mark a category insufficient merely because no risky operation was found. Inspect actual operations, '
    'guards, modifier bodies, state updates and call order. Name the decisive function or '
    'operation in the reason. source_review_scope.unresolved_facts contains known unknowns; '
    'do not assume an unavailable modifier/import is protective. Tool silence, errors and '
    'unlocated reports are not proof of safety. All supplied source is present; there are no '
    'omitted local bodies to request. A decisive unavailable fact still means insufficient.'
)


def build_source_review(aligned, labels, grounded=()):
    files = aligned['files']
    snapshots = {path: file['snapshot_id'] for path, file in files.items()}
    covered = {c['category'] for c in grounded}
    ungrounded_categories = {c['category'] for c in aligned['candidates']
                            if c['alignment'] in {'rejected', 'unlocated'}}
    questions = [dict(id='Q' + digest(['source-review', category, snapshots])[:16],
                       category=category, file=next(iter(files)), scope_files=sorted(files),
                       anchor_ids=[], record_ids=[], alignment='source_review', origin='source_review',
                       trigger='', state_variables=[])
                  for category in labels if category != 'no_target'
                  and (category not in covered or category in ungrounded_categories)]
    candidates = copy.deepcopy(list(grounded)) + questions
    if not candidates:
        raise ValueError('Full-source review requires at least one target category')
    # The existing lexical builder discovers actual unresolved imports/calls/
    # modifiers across all declarations. It does not supply invented warnings.
    basis = build_program_source_facts(aligned)
    code = [dict(id='source-' + digest([path, file['snapshot_id']])[:24],
                 kind='complete_source_snapshot', file=path, snapshot_id=file['snapshot_id'],
                 start=0, end=len(file['source']), lines=list(range(1, len(file['source'].splitlines()) + 1)),
                 text=file['source']) for path, file in files.items()]
    source_ids = {row['file']: row['id'] for row in code}
    rebased_ids = {row['id']: source_ids[row['file']] for row in basis['code']}

    def rebase(value):
        if isinstance(value, dict):
            return {k: rebase(v) for k, v in value.items()}
        if isinstance(value, list):
            return [rebase(v) for v in value]
        if isinstance(value, str):
            return rebased_ids.get(value, value)
        return value

    gaps = {}
    for gap in basis['unresolved_facts']:
        # No risk location was asserted by a whole-program question; all local
        # library bodies are already present in the complete snapshots.
        if gap['kind'] in {'unlocated_candidate', 'library_implementation'}:
            continue
        fact = rebase({k: v for k, v in gap.items()
                       if k not in {'id', 'candidate_id', 'resolvable_code_ids'}})
        key = 'source-gap-' + digest(fact)[:24]
        gaps[key] = dict(fact, id=key)
    binding = dict(code_ids=[c['id'] for c in code], guard_ids=[], summary_ids=[], state_relation_ids=[])
    context = dict(code=code, guards=[], summaries=[], state_relations=[], missing=[],
                   bindings={c['id']: copy.deepcopy(binding) for c in candidates},
                   source_review_scope=dict(origin='source_review', files=snapshots,
                       coverage='complete_provided_source_snapshots',
                       categories=[c['category'] for c in questions], unresolved_facts=list(gaps.values())),
                   limitations=[
                       'Full supplied source is reviewed directly; category questions are not analyzer findings.',
                       'Guards, modifier bodies, library bodies and state statements are in the verbatim source; no source-derived protection is automatically proven.',
                       'External files not supplied and decisive unresolved behavior remain unknown; review is not a formal safety proof.',
                   ])
    return candidates, context
