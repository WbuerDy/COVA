"""ELSA One-Shot, published three-tool WI, under the common token ledger.

This is an explicitly adapted baseline, not the paper's model/table reproduction.
Frozen author prompt, parsing, pruning, chunking and WI expressions are used;
all AST summaries and independent consensus trials are paid requests. There is
no output repair, unpaid extraction call, source truncation or automatic retry.
"""
from collections import Counter
import copy
import re

from contract_evidence.baselines.elsa_prompts import AuthorAssets, TOOLS
from contract_evidence.baselines.direct_baseline import source_material_sha256
from contract_evidence.runtime.prediction import _request
from contract_evidence.common.schema import digest, source_digest, validate_temperature
from contract_evidence.runtime.workflow import TokenBudget


class _Stop(Exception):
    def __init__(self, reason, status='incomplete'):
        super().__init__(reason)
        self.status = status


def analyze_elsa_report(record, tokenizer, model, api_base, total_budget=1048576,
                        context_window=98304, max_output_tokens=4096, timeout=1200,
                        transport=None, labels=None, dry_run=False, on_progress=None,
                        *, tool_reports, author_assets, temperature=0):
    """Return final findings, author winner, all trial votes, responses and costs.

    ``tool_reports`` is prepare_elsa_inputs(...)["tool_reports"]. The labels
    argument is accepted for runner compatibility; it never enters author
    prompts or filters predictions. ``on_progress`` must durably publish the
    pending ledger before returning. A callback failure propagates, preventing
    transport. Unknown usage stops immediately and is never retried.
    """
    temperature = validate_temperature(temperature)
    if not isinstance(model, str) or not model.strip() or not isinstance(api_base, str) or not api_base.strip():
        raise ValueError('An explicit model and endpoint are required')
    if type(max_output_tokens) is not int or not 0 < max_output_tokens <= 4096:
        raise ValueError('max_output_tokens must be positive and at most 4096')
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError('timeout must be positive')
    if type(dry_run) is not bool or on_progress is not None and not callable(on_progress):
        raise ValueError('Invalid dry_run or progress callback')
    fingerprint = getattr(tokenizer, 'fingerprint', None)
    if not isinstance(fingerprint, str) or not fingerprint:
        raise ValueError('The exact model tokenizer fingerprint is required')
    if not isinstance(record, dict) or not isinstance(record.get('source'), str) or not record['source'].strip():
        raise ValueError('A complete nonempty Solidity source is required')
    if record.get('dependencies'):
        raise ValueError('This frozen single-file ELSA baseline does not support dependency omission')
    if not isinstance(tool_reports, dict) or set(tool_reports) != set(TOOLS):
        raise ValueError('tool_reports must contain exactly the three registered tools')
    for tool, report in tool_reports.items():
        if (not isinstance(report, dict) or report.get('tool') != tool
                or type(report.get('available')) is not bool or not isinstance(report.get('text'), str)
                or report['available'] and not report['text'].strip()):
            raise ValueError('Invalid native report for ' + tool)
    assets = AuthorAssets(author_assets)
    budget = TokenBudget(total_budget, context_window)
    source = assets.clean_source(record['source'])
    compiler = record.get('compiler_ast') or {}
    result = dict(id=record.get('id', source_digest(record['source'])), mode='elsa_report',
        schema_version=1, model=model, temperature=temperature, api_base=api_base, status='incomplete', findings=[],
        author_winner=None, tokenizer_sha256=fingerprint, source_sha256=source_digest(record['source']),
        source_material_sha256=source_material_sha256(record), record_sha256=digest(record),
        cleaned_source_sha256=source_digest(source),
        tool_reports=copy.deepcopy(tool_reports), structure=dict(chunks=[], summaries=[]),
        tools={tool: dict(native_status=report['status'], available=report['available'],
                         status='pending' if report['available'] else 'unavailable',
                         winner=None, trials=[], rounds=[]) for tool, report in tool_reports.items()},
        method_meta=dict(name='ELSA-OneShot-WI3-published-weights', author=assets.provenance,
            tools=list(TOOLS), weights=dict(mythril=.3, slither=.2, smartcheck=.1),
            trials_per_round=3, max_rounds=5, max_repairs=0, matched_reproduction=False,
            structure_output_limit=min(1024, max_output_tokens), temperature=temperature,
            adaptations=['published WI3 composed with SmartBugs One-Shot prompts and consensus',
                'full cleaned source retained, bypassing author .sol.sol compressed-file fallback',
                'neutral code.sol combined-json wrapper reconstructed from frozen embedded AST',
                f'structure temperature .5 overridden to common {temperature}; output limit at most author 1024',
                'native text decoded as UTF-8 with BOM removed, avoiding author latin-1 mojibake and BOM-only votes',
                'failed transport is not an empty safe vote; no automatic retries or format repairs',
                'unavailable native tools abstain; valid partial exports retain native failure metadata'],
            compiler_provenance=copy.deepcopy(compiler.get('provenance'))),
        upstream_cost=dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)))

    def refresh():
        result['ledger'] = copy.deepcopy(budget.ledger)
        result['calls'] = len(budget.ledger)
        known = {key: sum(entry['usage'][key] for entry in budget.ledger if entry['usage'] is not None)
                 for key in ('input_tokens', 'output_tokens')}
        unknown = any(entry['usage'] is None for entry in budget.ledger)
        result['known_usage'] = known
        result['usage'] = None if unknown else known.copy()
        result['all_calls_total_tokens'] = None if unknown else sum(known.values())
        result['budget'] = dict(limit=total_budget, context_window=context_window,
                                charged_tokens=budget.charged, upstream_known=True, usage_unknown=unknown)
        if on_progress is not None:
            on_progress(copy.deepcopy(result))

    def count(messages):
        value = tokenizer.count(messages)
        if type(value) is not int or value < 0:
            raise ValueError('Tokenizer must return a nonnegative integer')
        return value

    def request(phase, messages, output_limit, **metadata):
        input_tokens = count(messages)
        if input_tokens + output_limit > context_window:
            raise _Stop('complete_request_does_not_fit_context_window')
        if not budget.can_call(input_tokens, output_limit):
            raise _Stop('request_does_not_fit_remaining_total_budget')
        payload = dict(model=model, messages=messages, max_tokens=output_limit, temperature=temperature)
        if phase == 'elsa_structure_summary':
            payload.update(top_p=1.0, frequency_penalty=0.0, presence_penalty=0.0)
        budget.start(phase, messages, input_tokens, output_limit)
        entry = budget.ledger[-1]
        entry.update(api_base=api_base, temperature=temperature, request_sha256=digest(payload), **metadata)
        refresh()
        try:
            response = (transport or _request)(api_base, payload, timeout)
            entry['response'] = copy.deepcopy(response)
            raw = response.get('usage') or {}
            usage = dict(input_tokens=raw.get('prompt_tokens'), output_tokens=raw.get('completion_tokens'))
            budget.finish(usage)
            if entry['usage'] is None:
                raise ValueError('Unknown actual model token usage')
            if usage['input_tokens'] != input_tokens:
                raise ValueError('Server input token count differs from local tokenizer')
            if usage['output_tokens'] > output_limit or budget.charged > total_budget:
                raise ValueError('Server exceeded reserved token limit')
            if response.get('model') != model:
                raise ValueError('Server returned a different model ID')
            choices = response.get('choices')
            if (not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict)
                    or choices[0].get('finish_reason') != 'stop'):
                raise ValueError('Truncated or multiple model responses')
            text = choices[0]['message']['content']
            if not isinstance(text, str):
                raise ValueError('Response content must be text')
            entry['status'] = 'ok'
        except (ValueError, TypeError, KeyError, IndexError, AttributeError, OSError) as error:
            if entry['status'] == 'pending':
                budget.finish(None)
            entry.update(status='failed', error=str(error))
            raise _Stop(str(error), 'failed') from error
        refresh()
        return text if phase == 'elsa_structure_summary' else text.strip()

    try:
        if not any(report['available'] for report in tool_reports.values()):
            raise _Stop('no_available_native_tool_reports')
        if not isinstance(compiler.get('ast'), dict) or not compiler['ast']:
            raise _Stop('missing_frozen_compiler_ast')
        chunks = assets.structure_chunks(compiler['ast'])
        result['structure']['chunks'] = chunks
        if not chunks:
            raise _Stop('empty_author_structure_chunks')
        # Verify source/report lower bound before spending anything on summaries.
        for tool in TOOLS:
            if tool_reports[tool]['available']:
                messages = assets.trial_messages(tool, tool_reports[tool]['text'], source, '')
                if count(messages) + max_output_tokens > context_window:
                    raise _Stop('complete_source_request_does_not_fit_context_window')
        for chunk in chunks:
            if count(assets.summary_messages(chunk)) + min(1024, max_output_tokens) > context_window:
                raise _Stop('structure_request_does_not_fit_context_window')
        if not budget.can_call(count(assets.summary_messages(chunks[0])), min(1024, max_output_tokens)):
            raise _Stop('request_does_not_fit_remaining_total_budget')
        if dry_run:
            raise _Stop('no_model_calls; final prompt size depends on paid structure summaries', 'prepared')
        for index, chunk in enumerate(chunks):
            summary = request('elsa_structure_summary', assets.summary_messages(chunk),
                              min(1024, max_output_tokens), chunk=index + 1)
            if not summary:
                raise _Stop('empty_author_structure_summary', 'failed')
            result['structure']['summaries'].append(summary)
        structure = '\n\n'.join(result['structure']['summaries']).strip()
        result['structure']['text'] = structure
        for tool in TOOLS:
            report, state = tool_reports[tool], result['tools'][tool]
            if not report['available']:
                continue
            messages = assets.trial_messages(tool, report['text'], source, structure)
            overall = Counter()
            for round_no in range(1, 6):
                trials = []
                for trial_no in range(1, 4):
                    text = request('elsa_one_shot_trial', messages, max_output_tokens,
                                   tool=tool, round=round_no, trial=trial_no)
                    trial = assets.parse_trial(text)
                    trials.append(trial)
                    state['trials'].append(dict(round=round_no, trial=trial_no, response=text,
                                                parsed=None if trial is None else sorted(trial)))
                votes = assets.tally_votes(trials)
                overall.update(votes)
                cast = sum(trial is not None for trial in trials)
                winner, n = assets.arg_max(votes)
                runner_up = sorted(votes.values(), reverse=True)[1] if len(votes) > 1 else 0
                consensus = bool(cast and n * 2 > cast and n > runner_up)
                state['rounds'].append(dict(round=round_no, votes=dict(votes), overall=dict(overall),
                                            cast=cast, winner=winner, consensus=consensus))
                if consensus:
                    break
            else:
                winner, _ = assets.arg_max(overall)
            state.update(status='ok', winner=[] if winner in (None, 'v_null') else [winner])
            refresh()
        winner = assets.select_final_vulnerability(*(result['tools'][tool]['winner'] or [] for tool in TOOLS))
        result['raw_author_winner'] = winner
        if winner is not None and re.fullmatch(r'SWC-\d{3}', winner) is None:
            raise _Stop('invalid_author_category_format: ' + winner, 'failed')
        result.update(author_winner=winner, status='ok')
        if winner is not None and winner != 'SWC-000':
            result['findings'] = [dict(id='ELSA-F1', category='benchmark_other' if winner == 'SWC-999' else winner,
                                      author_swc=winner, evidence=[], location=[],
                                      reason='Author One-Shot per-tool consensus and published WI3 final selection')]
    except _Stop as error:
        result.update(status=error.status, reason=str(error), findings=[], author_winner=None)
    refresh()
    return result


def project_elsa_report(row):
    """Project the author final selection; replay accepted votes and accounting.

    Incomplete rows retain their costs but cannot promote an intermediate vote
    to a finding. Successful rows must agree with their accepted raw responses.
    """
    if not isinstance(row, dict) or not isinstance(row.get('findings', []), list):
        raise ValueError('An ELSA result with findings array is required')
    temperature = validate_temperature(row.get('temperature', 0))
    if validate_temperature(row.get('method_meta', {}).get('temperature', 0)) != temperature:
        raise ValueError('Stored ELSA method temperature mismatch')
    for entry in row.get('ledger', []):
        if validate_temperature(entry.get('temperature', 0)) != temperature:
            raise ValueError('Stored ELSA ledger temperature mismatch')
    projected = {key: copy.deepcopy(row[key]) for key in (
        'id', 'status', 'reason', 'calls', 'usage', 'known_usage', 'upstream_cost',
        'ledger', 'model', 'temperature', 'elapsed_seconds', 'source_sha256', 'source_material_sha256',
        'tokenizer_sha256', 'all_calls_total_tokens', 'budget', 'author_winner', 'raw_author_winner', 'method_meta') if key in row}
    projected.update(findings=copy.deepcopy(row.get('findings', [])), projection='elsa_author_wi3_final_v1')
    if row.get('status') != 'ok':
        if projected['findings'] or row.get('author_winner') is not None:
            raise ValueError('Unaccepted ELSA result cannot contain final findings')
        return projected
    try:
        if row.get('mode') != 'elsa_report':
            raise ValueError('Expected accepted ELSA report mode')
        assets = AuthorAssets(row['method_meta']['author'])
        ledger = row['ledger']
        if not ledger or row['calls'] != len(ledger):
            raise ValueError('Accepted ELSA report needs a complete ledger')
        usage = dict(input_tokens=0, output_tokens=0)
        responses = []
        for entry in ledger:
            response = entry['response']
            observed = dict(input_tokens=response['usage']['prompt_tokens'],
                            output_tokens=response['usage']['completion_tokens'])
            if (entry['status'] != 'ok' or entry['usage'] != observed
                    or any(type(n) is not int or n < 0 for n in observed.values())
                    or observed['input_tokens'] != entry['input_tokens']
                    or observed['output_tokens'] > entry['output_limit']
                    or response['model'] != row['model']
                    or len(response['choices']) != 1 or response['choices'][0]['finish_reason'] != 'stop'):
                raise ValueError('Stored ELSA accepted response accounting mismatch')
            payload = dict(model=row['model'], messages=entry['messages'],
                           max_tokens=entry['output_limit'], temperature=temperature)
            if entry['phase'] == 'elsa_structure_summary':
                payload.update(top_p=1.0, frequency_penalty=0.0, presence_penalty=0.0)
            if digest(payload) != entry['request_sha256']:
                raise ValueError('Stored ELSA request hash mismatch')
            content = response['choices'][0]['message']['content']
            if not isinstance(content, str):
                raise ValueError('Stored ELSA response is not text')
            responses.append(content if entry['phase'] == 'elsa_structure_summary' else content.strip())
            for key in usage:
                usage[key] += observed[key]
        total = sum(usage.values())
        if (row['usage'] != usage or row['known_usage'] != usage or row['all_calls_total_tokens'] != total
                or row['budget']['charged_tokens'] != total or total > row['budget']['limit']):
            raise ValueError('Stored ELSA total accounting mismatch')
        chunks, summaries = row['structure']['chunks'], row['structure']['summaries']
        if not chunks or len(chunks) != len(summaries):
            raise ValueError('Incomplete paid ELSA structure pipeline')
        if row['structure']['text'] != '\n\n'.join(summaries).strip():
            raise ValueError('Stored ELSA structure join mismatch')
        for index, chunk in enumerate(chunks):
            if (ledger[index]['phase'] != 'elsa_structure_summary' or responses[index] != summaries[index]
                    or ledger[index]['messages'] != assets.summary_messages(chunk)):
                raise ValueError('Stored ELSA structure response mismatch')
        position = len(chunks)
        winners = []
        for tool in TOOLS:
            state = row['tools'][tool]
            if not state['available']:
                if state['winner'] is not None or state['trials']:
                    raise ValueError('Unavailable native tool cannot cast a vote')
                winners.append([])
                continue
            trials = state['trials']
            if state['status'] != 'ok' or not trials or len(trials) % 3 or len(trials) > 15:
                raise ValueError('Incomplete accepted author consensus')
            overall, parsed = Counter(), []
            winner = None
            for trial_index, trial in enumerate(trials):
                entry, text = ledger[position], responses[position]
                position += 1
                round_no, trial_no = trial_index // 3 + 1, trial_index % 3 + 1
                codes = assets.parse_trial(text)
                if (entry['phase'] != 'elsa_one_shot_trial' or entry['tool'] != tool
                        or entry['round'] != round_no or entry['trial'] != trial_no
                        or trial != dict(round=round_no, trial=trial_no, response=text, parsed=sorted(codes))):
                    raise ValueError('Stored ELSA trial differs from accepted ledger response')
                parsed.append(codes)
                if trial_no != 3:
                    continue
                votes = assets.tally_votes(parsed)
                overall.update(votes)
                winner, n = assets.arg_max(votes)
                cast = sum(value is not None for value in parsed)
                runner_up = sorted(votes.values(), reverse=True)[1] if len(votes) > 1 else 0
                consensus = bool(cast and n * 2 > cast and n > runner_up)
                if consensus:
                    if trial_index + 1 != len(trials):
                        raise ValueError('ELSA continued after author consensus')
                    break
                parsed = []
            if not consensus:
                if len(trials) != 15:
                    raise ValueError('ELSA stopped before consensus or five rounds')
                winner, _ = assets.arg_max(overall)
            selected = [] if winner in (None, 'v_null') else [winner]
            if state['winner'] != selected:
                raise ValueError('Stored ELSA tool winner differs from author consensus')
            winners.append(selected)
        if position != len(ledger):
            raise ValueError('Unaccounted ELSA model calls')
        winner = assets.select_final_vulnerability(*winners)
        expected = [] if winner in (None, 'SWC-000') else ['benchmark_other' if winner == 'SWC-999' else winner]
        if row['author_winner'] != winner or [finding['category'] for finding in projected['findings']] != expected:
            raise ValueError('Stored ELSA findings differ from author WI3 final selection')
    except (TypeError, KeyError, IndexError, AttributeError, StopIteration) as error:
        raise ValueError('Incomplete stored ELSA report') from error
    return projected
