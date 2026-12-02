"""Candidate verification, targeted supplementation and bounded classification.

Every model request is counted with its real chat tokenizer. A pending ledger
entry is published before transport; unknown usage stops the entire workflow.
"""
import copy

from contract_evidence.runtime.prediction import _request
from contract_evidence.source.prompt_view import compact_context, compact_risks
from contract_evidence.runtime.adjudication import (VERIFY, CLASSIFY, RECONCILE, CheckValidationError,
                           parse_checks as _parse_checks, response_format as _response_format, parse_final)
from contract_evidence.common.schema import DEFAULT_LABELS, digest, dumps, strict_json, validate_labels

NO_TARGET = 'no_target'
JOINT_LABELS = {**DEFAULT_LABELS, NO_TARGET: 'No target vulnerability found within the analyzed scope; not a safety proof'}


def _usage(value):
    return (isinstance(value, dict) and all(type(value.get(k)) is int and value[k] >= 0
                                          for k in ('input_tokens', 'output_tokens')))


class TokenBudget:
    def __init__(self, total, window, used=0):
        if any(type(n) is not int or n <= 0 for n in (total, window)) or type(used) is not int or used < 0:
            raise ValueError('Budgets must be positive integers and prior usage nonnegative')
        self.total, self.window, self.charged = total, window, used
        self.ledger = []
        self.unknown = False

    def can_call(self, input_tokens, output_limit, reserve=0):
        return (not self.unknown and input_tokens + output_limit <= self.window
                and self.charged + input_tokens + output_limit + reserve <= self.total)

    def start(self, phase, messages, input_tokens, output_limit):
        if not self.can_call(input_tokens, output_limit):
            raise ValueError('Request exceeds available budget or context window')
        bound = input_tokens + output_limit
        self.charged += bound
        self.ledger.append(dict(phase=phase, status='pending', input_tokens=input_tokens,
                                output_limit=output_limit, reservation=bound, usage=None,
                                messages=copy.deepcopy(messages)))

    def finish(self, usage):
        item = self.ledger[-1]
        item['usage'] = usage if _usage(usage) else None
        item['status'] = 'received' if item['usage'] is not None else 'unknown_usage'
        if item['usage'] is None:
            self.unknown = True
        else:
            self.charged += sum(item['usage'][k] for k in ('input_tokens', 'output_tokens')) - item['reservation']


def _messages(instruction, data):
    return [dict(role='system', content=instruction), dict(role='user', content=dumps(data))]


def _count(tokenizer, messages):
    count = tokenizer.count(messages)
    if type(count) is not int or count < 0:
        raise ValueError('Tokenizer must return a nonnegative integer')
    return count


def _evidence_ids(context, candidates):
    ids = {r for c in candidates for r in c['record_ids']}
    for field in ('code', 'guards', 'summaries', 'state_relations'):
        ids.update(row['id'] for row in context.get(field, []))
    return sorted(ids)


def _risk_material(risks):
    """Share exact source excerpts; retain each analyzer's interpretation."""
    reports, excerpts = [], {}
    for risk in risks:
        report = copy.deepcopy(risk)
        for pointer in report.get('source_pointers', []):
            identity = (pointer['file'], pointer['snapshot_id'], pointer['start'], pointer['end'])
            excerpts.setdefault(identity, copy.deepcopy(pointer))
            pointer.pop('quote', None)
        reports.append(report)
    return reports, list(excerpts.values())




def analyze(record, tokenizer, model, api_base, total_budget, context_window,
            max_output_tokens=1024, max_rounds=2, timeout=120, transport=None,
            labels=None, dry_run=False, on_progress=None, max_repairs=1, full_source_fallback=False,
            native_api_base=None, native_context_window=32768, source_first=False, taxonomy_review=False,
            full_method=False, alignment_k_hop=3, max_ambiguity_sinks=3):
    from contract_evidence.collection.candidates import align_candidates
    from contract_evidence.source.context import build_shared_context, select_context

    if not isinstance(model, str) or not model.strip():
        raise ValueError('An explicit fixed model is required')
    if type(max_output_tokens) is not int or max_output_tokens <= 0:
        raise ValueError('max_output_tokens must be positive')
    if type(max_rounds) is not int or max_rounds < 0 or timeout <= 0:
        raise ValueError('Invalid round limit or timeout')
    if type(max_repairs) is not int or max_repairs < 0:
        raise ValueError('max_repairs must be a nonnegative integer')
    if type(full_source_fallback) is not bool:
        raise ValueError('full_source_fallback must be boolean')
    if type(source_first) is not bool:
        raise ValueError('source_first must be boolean')
    if type(taxonomy_review) is not bool:
        raise ValueError('taxonomy_review must be boolean')
    if type(full_method) is not bool or full_method and source_first:
        raise ValueError('full_method must be boolean and cannot be combined with source_first')
    if native_api_base is not None and (not isinstance(native_api_base, str) or not native_api_base.strip()):
        raise ValueError('native_api_base must be a nonempty URL when supplied')
    if type(native_context_window) is not int or native_context_window <= 0:
        raise ValueError('native_context_window must be a positive integer')
    labels = validate_labels(JOINT_LABELS if labels is None else labels)
    if NO_TARGET not in labels:
        raise ValueError('Joint labels must include no_target')
    aligned = align_candidates(record, alignment_k_hop=alignment_k_hop,
                               max_ambiguity_sinks=max_ambiguity_sinks)
    alignment = aligned['semantic_alignment']
    unresolved_gap = alignment.get('unresolved_gap_count',
                                   alignment.get('legacy_opaque_region_count', len(alignment.get('opaque_regions', []))))
    original_candidates = copy.deepcopy(aligned['candidates'])
    target_candidates = [c for c in original_candidates if c['category'] in labels] if full_source_fallback or taxonomy_review else original_candidates
    source_review = taxonomy_review or (full_source_fallback and (not target_candidates or any(
        c['alignment'] in {'rejected', 'unlocated'} for c in target_candidates)))
    if full_method:
        from contract_evidence.source.full_method import build_full_context
        raw_candidates, context = build_full_context(aligned, labels, taxonomy_review)
        source_review = any(c.get('origin') == 'source_review' for c in raw_candidates)
    elif source_review:
        from contract_evidence.source.source_review import build_source_review
        grounded = [c for c in target_candidates if c['alignment'] not in {'rejected', 'unlocated'}]
        raw_candidates, context = build_source_review(aligned, labels, grounded)
    else:
        raw_candidates = target_candidates
        context = build_shared_context(dict(aligned, candidates=raw_candidates))
    candidates = [dict(c, hypothesis=labels.get(c['category'], 'Evaluate the vulnerability described by the report'))
                  for c in raw_candidates]
    source_view = None
    full_view, full_audit = None, None
    if full_method:
        from contract_evidence.source.full_method import build_view
        full_view, full_audit = build_view(record, aligned, candidates, context, tokenizer,
                                         context_window, max_output_tokens)
    if source_first:
        from contract_evidence.source.source_prompt import build_view
        # Full-source fallback has a rebased audit context. Keep missing
        # definitions bound to original grounded sites for this model view.
        requirements = build_shared_context(dict(aligned, candidates=[
            c for c in candidates if c.get('origin') != 'source_review'])) if source_review else context
        if source_review:
            requirements['source_review_scope'] = context['source_review_scope']
        source_view = build_view(aligned, candidates, requirements)
    upstream = record.get('upstream_cost')
    known_upstream = (isinstance(upstream, dict) and type(upstream.get('calls')) is int
                      and upstream['calls'] >= 0 and _usage(upstream.get('usage')))
    used = sum(upstream['usage'][k] for k in ('input_tokens', 'output_tokens')) if known_upstream else 0
    budget = TokenBudget(total_budget, context_window, used)
    result = dict(id=record.get('id', digest(record)), mode='joint', schema_version=2,
                  model=model, status='incomplete', prediction=None, checks=[],
                  protocol_version=7 if full_method else 6 if native_api_base is not None or source_first or taxonomy_review else 5, max_repairs=max_repairs,
                  taxonomy_review=taxonomy_review,
                  source_first=source_first, model_source_view=source_view,
                  native_api_base=native_api_base, native_context_window=native_context_window,
                  decision_policy='principal_supported_with_explicit_unresolved',
                  unreviewed_expansion_ids=[],
                  analysis_route='full_source_review' if source_review else 'static_candidates',
                  full_source_fallback=full_source_fallback, original_candidates=original_candidates,
                  candidates=candidates, risk_evidence=aligned['risk_evidence'],
                  semantic_alignment=aligned['semantic_alignment'],
                  source_snapshots={path: item['snapshot_id'] for path, item in aligned['files'].items()},
                  tool_runs=aligned['tool_runs'], tool_matrix=aligned['tool_matrix'],
                  shared_context=context, diagnostics=aligned.get('diagnostics', []),
                  upstream_cost=copy.deepcopy(upstream), input_budget=context_window,
                  output_limit=max_output_tokens, labels_sha256=digest(labels),
                  tokenizer_sha256=getattr(tokenizer, 'fingerprint', None),
                  material_sha256=digest({k: record.get(k) for k in (
                      'source', 'filename', 'dependencies', 'compiler_ast', 'evidence', 'tool_runs', 'label_policy')}))
    if full_method:
        result.update(full_method=True, model_full_view=full_view, full_method_audit=full_audit,
                      source_material_sha256=full_audit['source_material_sha256'],
                      label_policy_sha256=digest(record.get('label_policy',
                          'Principal supported target vulnerability with the most direct source evidence '
                          'and fewest unverified assumptions; preserve unrelated unknowns separately.')),
                      api_base=api_base, endpoint_mode='extended', endpoint_context_window=context_window,
                      analysis_route='full_method_with_taxonomy_review' if source_review else 'full_method_candidates')

    def refresh():
        result['unresolved_candidate_ids'] = [c['candidate_id'] for c in result['checks']
                                               if c['verdict'] == 'insufficient']
        result['ledger'] = copy.deepcopy(budget.ledger)
        result['calls'] = len(budget.ledger)
        unknown = any(e['usage'] is None for e in budget.ledger)
        result['usage'] = None if unknown else {
            key: sum(e['usage'][key] for e in budget.ledger) for key in ('input_tokens', 'output_tokens')}
        result['all_calls_total_tokens'] = (used + sum(result['usage'].values())
                                             if known_upstream and result['usage'] is not None else None)
        result['budget'] = dict(limit=total_budget, context_window=context_window,
                                charged_tokens=budget.charged, upstream_known=known_upstream)
        if on_progress:
            on_progress(copy.deepcopy(result))

    def stop(reason, status='incomplete'):
        result.update(status=status, reason=reason)
        refresh()
        return result

    if not known_upstream:
        return stop('unknown_upstream_cost')
    if not candidates and unresolved_gap and not dry_run:
        return stop('opaque_evidence_gap')
    ungrounded = [c for c in candidates if c['alignment'] in {'rejected', 'unlocated'}]
    if ungrounded:
        result['checks'] = [dict(candidate_id=c['id'], verdict='insufficient', evidence=[],
                                 reason='Candidate lacks valid source grounding') for c in ungrounded]
        return stop('ungrounded_candidates_require_source_evidence')
    known_scope = any(r.get('status') == 'ok' and set(r.get('supports') or []) & (set(labels) - {NO_TARGET}) and
                      set((r.get('scope') or {}).get('files', [])) & set(aligned['files'])
                      for r in aligned['tool_runs'])
    if not candidates and not known_scope and not source_review:
        return stop('no_candidates_and_no_completed_analysis_scope')
    all_ids = [c['id'] for c in candidates]
    candidate_expansions = {c['id']: {i for gap in context['missing'] if gap['candidate_id'] == c['id']
                                    for i in gap.get('resolvable_code_ids', [])} for c in candidates}
    if full_method:
        candidate_expansions = {c['id']: {
            p['id'] for p in full_audit.get('metadata_pages', [])
            if c.get('origin') == 'source_review' or set(p['record_ids']) & (
                set(c['record_ids']) | set(context['bindings'][c['id']]['state_relation_ids']))}
            for c in candidates}

    def candidate_evidence(candidate, extras=()):
        if full_method:
            return full_audit['allowed_evidence'][candidate['id']]
        if source_first:
            return source_view['allowed_evidence'][candidate['id']]
        # A shared prompt does not authorize one candidate to cite another
        # candidate's requested implementation as its own counterevidence.
        relevant = set(extras) & candidate_expansions[candidate['id']]
        return _evidence_ids(select_context(context, [candidate['id']], relevant), [candidate])

    complete_context = select_context(context, all_ids)
    final_allowed = {c['id']: candidate_evidence(c) for c in candidates}
    model_risks = [r for r in aligned['risk_evidence'] if r['category'] in labels] if full_source_fallback and not full_method else aligned['risk_evidence']
    result['model_risk_evidence_ids'] = [r['id'] for r in model_risks]
    result['unmapped_report_ids'] = [r['id'] for r in aligned['risk_evidence'] if r['category'] not in labels]
    reports, excerpts = _risk_material(model_risks) if not full_method else ([], [])
    if source_review:
        # Complete file snapshots already contain every grounded excerpt. Keep
        # raw warning provenance in the result, without repeating entire bodies.
        excerpts = []
    reports = compact_risks(reports)
    excerpts = compact_risks([dict(source_pointers=excerpts)])[0]['source_pointers']
    # Each HTTP request is stateless: carry concrete excerpts and the reasons,
    # not a claim that the model remembers prior candidate verification calls.
    final_base = dict(phase='classify', labels=labels, source_snapshots=result['source_snapshots'],
                      label_policy=record.get('label_policy',
                          'Principal supported target vulnerability with the most direct source evidence '
                          'and fewest unverified assumptions; preserve unrelated unknowns separately.'),
                      candidates=candidates, allowed_evidence=final_allowed,
                      risk_evidence=reports, source_excerpts=excerpts,
                      context=compact_context(complete_context) if not full_method else None,
                      tool_runs=aligned['tool_runs'])
    if source_first:
        final_base = dict(source_view, phase='classify', labels=labels,
                          label_policy=final_base['label_policy'])
    if full_method:
        final_base = dict(full_view, phase='classify', labels=labels,
                          label_policy=final_base['label_policy'])

    def final_messages(checks):
        return _messages(CLASSIFY, dict(final_base, checks=[
            {k: c[k] for k in ('candidate_id', 'verdict', 'evidence', 'reason')} for c in checks]))

    # Reserve for all advertised supplemental references as well, even when
    # the first verification turns out not to need them.
    expansion_ids = {i for gap in complete_context.get('missing', []) for i in gap.get('resolvable_code_ids', [])}
    reserve_context = select_context(context, all_ids, expansion_ids)
    reserve_ids = (sorted({i for values in final_allowed.values() for i in values}) if full_method else
                   _evidence_ids(reserve_context, candidates))
    # Four citations per candidate and 120 characters per reason bound final
    # verification text. FULL constrains reasons to unescaped printable ASCII;
    # other modes reserve four UTF-8 bytes per character. Both retain boundary
    # margin in addition to the concretely tokenized citation placeholders.
    check_reserve = 184 if full_method else 544
    longest_ids = sorted(reserve_ids, key=lambda i: _count(tokenizer, _messages('', i)), reverse=True)[:4]
    placeholders = [dict(candidate_id=c['id'], verdict='insufficient', evidence=longest_ids, reason='') for c in candidates]
    reserve_allowed = {c['id']: candidate_evidence(c, expansion_ids) for c in candidates}
    reserve_data = dict(final_base, allowed_evidence=reserve_allowed,
                        context=compact_context(reserve_context) if not full_method else None,
                        checks=placeholders)
    if source_first or full_method:
        reserve_data.pop('context')
    if full_method:
        reserve_data['allowed_evidence'] = full_view['allowed_evidence']
    final_bound = _count(tokenizer, _messages(CLASSIFY, reserve_data)) + check_reserve * len(candidates) + 64
    final_reserve = final_bound + max_output_tokens
    if not budget.can_call(final_bound, max_output_tokens):
        return stop('final_classification_reservation_does_not_fit')

    all_extras, full_plans = set(), {}

    def full_plan(extras):
        from contract_evidence.source.full_method import render_view
        key = tuple(sorted(extras))
        if key not in full_plans:
            view = render_view(full_view, full_audit, extras)
            data = dict(final_base, **{k: v for k, v in view.items() if k != 'candidates'}, checks=placeholders)
            bound = _count(tokenizer, _messages(CLASSIFY, data)) + check_reserve * len(candidates) + 64
            full_plans[key] = (view, bound)
        return full_plans[key]

    def verification(group, extras=(), previous=()):
        if full_method:
            from contract_evidence.source.full_method import page_catalog
            ids = {c['id'] for c in group}
            included = set(extras) | all_extras
            available = []
            eligible = {p for cid in ids for p in candidate_expansions[cid]}
            if len(included) < 2:
                for page in page_catalog(full_audit, included):
                    if page['id'] in eligible and full_plan(included | {page['id']})[1] + max_output_tokens <= context_window:
                        available.append(page)
            data = dict(full_plan(included)[0], phase='verify', labels=labels,
                        candidates=[c for c in full_view['candidates'] if c['id'] in ids],
                        allowed_evidence={cid: full_view['allowed_evidence'][cid] for cid in ids},
                        available_expansions=available, previous_checks=list(previous),
                        metadata_page_limit=dict(global_maximum=2, remaining=max(0, 2 - len(included)), per_request=1))
            instruction = VERIFY + ' Interpret the supplied evidence using representation_rules.'
            if source_review:
                from contract_evidence.source.source_review import INSTRUCTION
                instruction += INSTRUCTION
            return _messages(instruction, data), {cid: full_audit['allowed_evidence'][cid] for cid in ids}, {p['id'] for p in data['available_expansions']}
        if source_first:
            from contract_evidence.source.source_prompt import INSTRUCTION
            ids = {c['id'] for c in group}
            data = dict(source_view, phase='verify', labels={c['category']: labels[c['category']]
                        for c in group if c['category'] in labels},
                        candidates=[c for c in source_view['candidates'] if c['id'] in ids],
                        allowed_evidence={cid: source_view['allowed_evidence'][cid] for cid in ids},
                        unresolved_facts=[g for g in source_view['unresolved_facts'] if g['candidate_id'] in ids],
                        insufficient_ids=[cid for cid in source_view['insufficient_ids'] if cid in ids],
                        available_expansions=[], previous_checks=list(previous))
            return _messages(INSTRUCTION, data), data['allowed_evidence'], set()
        selected = select_context(context, [c['id'] for c in group], extras)
        included = {c['id'] for c in selected['code']}
        expansions = {i for gap in selected.get('missing', []) for i in gap.get('resolvable_code_ids', [])} - included
        catalog = [{k: c[k] for k in ('id', 'file', 'lines')} for c in context['code'] if c['id'] in expansions]
        record_ids = {r for c in group for r in c['record_ids']}
        allowed = {c['id']: candidate_evidence(c, extras) for c in group}
        data = dict(phase='verify', labels=labels, candidates=group, context=compact_context(selected), allowed_evidence=allowed,
                    risk_evidence=reports if source_review else [r for r in reports if r['id'] in record_ids],
                    tool_matrix={c['id']: aligned['tool_matrix'].get(c['id'], []) for c in group},
                    available_expansions=catalog, previous_checks=list(previous))
        instruction = VERIFY
        if source_review:
            from contract_evidence.source.source_review import INSTRUCTION
            instruction += INSTRUCTION
            data['tool_runs'] = aligned['tool_runs']
        return _messages(instruction, data), allowed, expansions

    def verification_format(group, allowed, expansions, phase='verify'):
        response = _response_format(phase, group, allowed, expansions, labels=labels)
        if full_method:
            from contract_evidence.source.full_method import REASON_PATTERN
            response['json_schema']['schema']['properties']['requests']['maxItems'] = min(1, len(expansions))
            for entry in response['json_schema']['schema']['properties']['checks']['properties'].values():
                for branch in entry['anyOf']:
                    branch['properties']['reason'] = dict(type='string', pattern=REASON_PATTERN)
        if source_first or full_method:
            entries = response['json_schema']['schema']['properties']['checks']['properties']
            constraints = full_view if full_method else source_view
            for cid in set(entries) & set(constraints['insufficient_ids']):
                entries[cid]['anyOf'] = [b for b in entries[cid]['anyOf']
                                         if b['properties']['verdict']['enum'] == ['insufficient']]
        return response

    def parse_verification(text, group, allowed, expansions):
        validation_error = None
        try:
            value = _parse_checks(text, group, allowed, expansions)
        except CheckValidationError as error:
            # Partial checks may be structurally valid yet violate a source
            # constraint. Filter them before the repair path can retain them.
            validation_error = error
            value = dict(checks=error.valid_checks, requests=error.requests)
        if source_first or full_method:
            constraints = full_view if full_method else source_view
            invalid = [c['candidate_id'] for c in value['checks']
                       if c['candidate_id'] in constraints['insufficient_ids'] and c['verdict'] != 'insufficient']
            if invalid:
                raise CheckValidationError(
                    (validation_error.issues if validation_error else [])
                    + ['Unresolved withdrawal modifier cannot establish authorization'],
                    [c for c in value['checks'] if c['candidate_id'] not in invalid],
                    sorted(set(invalid) | set(validation_error.invalid_ids if validation_error else [])),
                    value['requests'])
        if full_method and value['requests'] and (len(value['requests']) > 1 or
                not any(c['verdict'] == 'insufficient' for c in value['checks'])):
            raise CheckValidationError(['Metadata requests require an insufficient check and at most one page'],
                                       value['checks'], requests=[])
        if full_method:
            import re
            from contract_evidence.source.full_method import REASON_PATTERN
            invalid = [c['candidate_id'] for c in value['checks'] if not re.fullmatch(REASON_PATTERN, c['reason'])]
            if invalid:
                raise CheckValidationError((validation_error.issues if validation_error else []) +
                    ['Reasons must be bounded printable ASCII without quotes or backslashes'],
                    [c for c in value['checks'] if c['candidate_id'] not in invalid],
                    sorted(set(invalid) | set(validation_error.invalid_ids if validation_error else [])), value['requests'])
        if validation_error is not None:
            raise validation_error
        return value

    groups = []
    for candidate in candidates:
        if groups and len(groups[-1]) < max(1, max_output_tokens // 256):
            proposed = groups[-1] + [candidate]
            messages, _, _ = verification(proposed)
            if _count(tokenizer, messages) + max_output_tokens <= context_window:
                groups[-1] = proposed
                continue
        messages, _, _ = verification([candidate])
        if _count(tokenizer, messages) + max_output_tokens > context_window:
            return stop('candidate_context_does_not_fit: ' + candidate['id'])
        groups.append([candidate])
    initial_bounds = [_count(tokenizer, verification(g)[0]) + max_output_tokens for g in groups]
    result['planned_calls'] = len(groups) + 1
    result['groups'] = [[c['id'] for c in g] for g in groups]
    if full_method:
        result['metadata_page_limit'] = 2
        result['metadata_page_preflight'] = [dict(id=key[0], final_input_bound=value[1],
            fits=value[1] + max_output_tokens <= context_window)
            for key, value in full_plans.items() if len(key) == 1]
    result['initial_reservation'] = sum(initial_bounds) + final_reserve
    if used + result['initial_reservation'] > total_budget:
        return stop('verification_and_final_reservation_do_not_fit')
    if dry_run:
        return stop('no_model_calls', 'prepared')
    repairs_used = 0
    unresolved_reason = 'unresolved_evidence'
    deferred_requests = set()
    deferred_candidates = set()

    def retain(checks):
        ids = {c['candidate_id'] for c in checks}
        result['checks'] = [c for c in result['checks'] if c['candidate_id'] not in ids] + checks

    def call(phase, messages, response_format, reserve=0):
        count = _count(tokenizer, messages)
        if not budget.can_call(count, max_output_tokens, reserve):
            return None
        use_native = native_api_base is not None and count + max_output_tokens <= native_context_window
        endpoint = native_api_base if use_native else api_base
        budget.start(phase, messages, count, max_output_tokens)
        budget.ledger[-1].update(api_base=endpoint, endpoint_mode='native' if use_native else 'extended',
                                endpoint_context_window=native_context_window if use_native else context_window)
        payload = dict(model=model, messages=messages, max_tokens=max_output_tokens, temperature=0,
                       response_format=response_format)
        budget.ledger[-1]['response_format'] = response_format
        budget.ledger[-1]['request_sha256'] = digest(payload)
        refresh()
        try:
            response = (transport or _request)(endpoint, payload, timeout)
            budget.ledger[-1]['response'] = response
            raw = response.get('usage') or {}
            usage = dict(input_tokens=raw.get('prompt_tokens'), output_tokens=raw.get('completion_tokens'))
            budget.finish(usage)
            if not _usage(usage):
                raise ValueError('Unknown actual model token usage')
            if usage['input_tokens'] != count:
                raise ValueError('Server input token count differs from local tokenizer; stopping')
            if usage['output_tokens'] > max_output_tokens or budget.charged > total_budget:
                raise ValueError('Server exceeded reserved token limit')
            if response.get('model') != model:
                raise ValueError('Server returned a different model ID')
            choices = response.get('choices', [])
            if len(choices) != 1 or choices[0].get('finish_reason') != 'stop':
                raise ValueError('Truncated or multiple model responses')
            text = choices[0]['message']['content']
            if not isinstance(text, str):
                raise ValueError('Response content must be text')
            budget.ledger[-1]['status'] = 'ok'
            refresh()
            return text
        except (ValueError, TypeError, KeyError, IndexError, AttributeError, OSError) as error:
            if budget.ledger[-1]['status'] == 'pending':
                budget.finish(None)
            budget.ledger[-1].update(status='failed', error=str(error))
            raise ValueError(str(error)) from error

    try:
        for number, group in enumerate(groups):
            reserve = final_reserve + sum(initial_bounds[number+1:])
            extras, previous = set(), []
            for round_number in range(max_rounds + 1):
                messages, allowed, expansions = verification(group, extras, previous)
                if full_method:
                    expanded_bound = full_plan(all_extras)[1]
                    if expanded_bound + max_output_tokens > context_window:
                        return stop('requested_full_metadata_does_not_fit_final_context')
                    reserve = expanded_bound + max_output_tokens + sum(initial_bounds[number+1:])
                response_format = verification_format(group, allowed, expansions)
                text = call('verify' if round_number == 0 else 'supplement', messages, response_format, reserve)
                if text is None:
                    if not previous:
                        return stop('supplement_budget_exhausted')
                    deferred_requests.update(value['requests'])
                    if full_method:
                        deferred_candidates.update(c['candidate_id'] for c in previous if c['verdict'] == 'insufficient')
                    unresolved_reason = 'supplement_budget_exhausted'
                    break
                try:
                    value = parse_verification(text, group, allowed, expansions)
                except (CheckValidationError, ValueError) as error:
                    valid = getattr(error, 'valid_checks', [])
                    retain(valid)
                    budget.ledger[-1]['validation_error'] = str(error)
                    if repairs_used >= max_repairs:
                        raise
                    invalid_ids = set(getattr(error, 'invalid_ids', []))
                    repair_group = [c for c in group if c['id'] in invalid_ids] if invalid_ids else group
                    repair_messages, repair_allowed, repair_expansions = verification(repair_group, extras, valid)
                    repair_data = strict_json(repair_messages[1]['content'])
                    repair_data.update(validation_feedback=str(error), rejected_response=text)
                    repaired = call('repair', _messages(repair_messages[0]['content'], repair_data),
                                    verification_format(repair_group, repair_allowed, repair_expansions), reserve)
                    if repaired is None:
                        return stop('protocol_repair_budget_exhausted')
                    repairs_used += 1
                    revised = parse_verification(repaired, repair_group, repair_allowed, repair_expansions)
                    repaired_ids = {c['candidate_id'] for c in revised['checks']}
                    value = dict(checks=[c for c in valid if c['candidate_id'] not in repaired_ids] + revised['checks'],
                                 requests=sorted(set(getattr(error, 'requests', [])) | set(revised['requests'])))
                if full_method and (len(value['requests']) > 1 or len(all_extras | set(value['requests'])) > 2):
                    return stop('metadata_page_request_limit_exceeded')
                previous = value['checks']
                retain(previous)
                if all(c['verdict'] != 'insufficient' for c in previous) and not value['requests']:
                    break
                if not value['requests']:
                    break
                if round_number == max_rounds:
                    deferred_requests.update(value['requests'])
                    if full_method:
                        deferred_candidates.update(c['candidate_id'] for c in previous if c['verdict'] == 'insufficient')
                    unresolved_reason = 'supplement_round_limit'
                    break
                extras.update(value['requests'])
                all_extras.update(value['requests'])
            # Preserve complete expanded source, not just its identifier, for classification.
            for c in group:
                final_allowed[c['id']] = candidate_evidence(c, extras)
        if full_method:
            final_base.update(full_plan(all_extras)[0])
            result['included_metadata_page_ids'] = sorted(all_extras)
            result['unread_metadata_page_ids'] = sorted({p['id'] for p in full_audit.get('metadata_pages', [])} - all_extras)
        elif not source_first:
            final_base['context'] = compact_context(select_context(context, all_ids, all_extras))
        result['unreviewed_expansion_ids'] = sorted(deferred_requests)
        if any(c['verdict'] == 'supported' and (c['candidate_id'] in deferred_candidates if full_method else
               candidate_expansions[c['candidate_id']] & deferred_requests)
               for c in result['checks']):
            return stop('supported_candidate_requested_unreviewed_evidence')
        if ((deferred_requests or any(c['verdict'] == 'insufficient' for c in result['checks']))
                and not any(c['verdict'] == 'supported' for c in result['checks'])):
            return stop(unresolved_reason)
        text = call('classify', final_messages(result['checks']),
                    _response_format('classify', candidates, final_allowed, labels=labels, checks=result['checks']))
        if text is None:
            return stop('final_classification_budget_exhausted')
        try:
            prediction = parse_final(text, labels, candidates, result['checks'], final_allowed)
        except ValueError as error:
            budget.ledger[-1]['validation_error'] = str(error)
            if repairs_used >= max_repairs:
                raise
            # Verification can be split into small groups; a joint correction
            # cannot. Keep the same per-check capacity plus a prediction slot,
            # and never send a correction whose output allowance is too small.
            if 256 * len(candidates) + 128 > max_output_tokens:
                return stop('reconciliation_output_capacity_exceeded')
            data = dict(final_base, phase='reconcile',
                        previous_checks=result['checks'], rejected_prediction=text, validation_feedback=str(error),
                        allowed_evidence=final_base['allowed_evidence'] if full_method else final_allowed)
            repaired = call('reconcile', _messages(RECONCILE, data),
                            verification_format(candidates, final_allowed, [], phase='reconcile'))
            if repaired is None:
                return stop('reconciliation_budget_exhausted')
            combined = strict_json(repaired)
            if not isinstance(combined, dict) or set(combined) != {'checks', 'requests', 'prediction'}:
                raise ValueError('Reconciliation requires checks, requests and prediction')
            revised = parse_verification(dumps({k: combined[k] for k in ('checks', 'requests')}), candidates, final_allowed, [])
            retain(revised['checks'])
            if combined['prediction'] is None:
                return stop('unresolved_after_reconciliation')
            prediction = parse_final(dumps(combined['prediction']), labels, candidates, result['checks'], final_allowed)
        if prediction['label'] == NO_TARGET and unresolved_gap:
            result['prediction'] = None
            return stop('opaque_evidence_gap')
        result.update(status='ok', prediction=prediction)
        refresh()
        return result
    except (ValueError, TypeError, KeyError, IndexError, AttributeError) as error:
        return stop(str(error), 'failed')
