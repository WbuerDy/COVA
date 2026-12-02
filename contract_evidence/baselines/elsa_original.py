"""Execute supplied ELSA OneShot/WI7 functions with an accounted local transport.

Author code is never edited or imported for its top-level side effects. Only its
function definitions execute, with the normal stdlib globals and a transport shim.
"""
import ast
from collections import Counter, defaultdict
import contextlib
import copy
import hashlib
import io
import json
import logging
import os
from pathlib import Path
import re
import time
from types import SimpleNamespace

from contract_evidence.baselines.direct_baseline import source_material_sha256
from contract_evidence.runtime.prediction import _request
from contract_evidence.common.schema import digest, validate_temperature
from contract_evidence.runtime.workflow import TokenBudget
from contract_evidence.common.taxonomy import family_policy_metadata

TOOLS = ('mythril', 'slither', 'smartcheck', 'manticore', 'osiris', 'oyente', 'honeybadger')
ONE_SHOT = 'smartbugs_curated/LLM-assisted/one_shot/GPT-3_5_turbo/'
COT = 'smartbugs_curated/LLM-assisted/CoT/GPT-3_5_turbo/'
COT_OS = 'elsa_cot_os_fixed_v1'
MAIN_TOOLS = ('mythril', 'slither', 'smartcheck')
FAMILY_POLICY = 'smartbugs-elsa-legacy-union-v1'
EXPERT_MAP = dict(arithmetic='mythril', access_control='mythril', front_running='mythril',
    reentrancy='slither', bad_randomness='slither', historical_other='slither',
    unchecked_low_level_calls='smartcheck', time_manipulation='smartcheck', denial_of_service='smartcheck')
WI3_SOURCE = 'ZKP_contract/LLM-assisted/CoT/GPT-3_5_turbo/Weighted_Integration.py'


def swc_finding(swc, tool, reason):
    return dict(id='ELSA-'+tool+'-'+swc, category='benchmark_other' if swc=='SWC-999' else swc,
        author_swc=swc, expert=tool, evidence=[], location=[], reason=reason)


def select_fixed_experts(states):
    """Select by prediction family only; no sample labels or target-truth input."""
    projection=family_policy_metadata(FAMILY_POLICY)['category_to_family']
    result=dict(map=copy.deepcopy(EXPERT_MAP),map_sha256=digest(EXPERT_MAP),findings=[],
                unassessed_families=[],rejected_winners=[],unsupported_winners=[],invalid_winners=[])
    for tool in MAIN_TOOLS:
        state=states[tool];winners=state.get('winner')
        valid=isinstance(winners,list) and len(winners)<=1 and all(
            isinstance(w,str) and re.fullmatch(r'SWC-[0-9]{3}',w) for w in winners)
        if state['status']!='ok' or not valid:
            result['unassessed_families'].extend(f for f,t in EXPERT_MAP.items() if t==tool)
            if state['status']=='ok' and not valid:
                result['invalid_winners'].append(dict(tool=tool,winner=winners))
            continue
        for swc in winners:
            if swc=='SWC-000':continue
            finding=swc_finding(swc,tool,'Predeclared post-consensus expert selection')
            family=projection.get(finding['category'])
            if family not in EXPERT_MAP:
                result['unsupported_winners'].append(dict(tool=tool,winner=swc,family=family))
                finding['reason']='Unmapped author winner retained as reported extra'
                result['findings'].append(finding)
            elif EXPERT_MAP[family]==tool:
                result['findings'].append(finding)
            else:
                result['rejected_winners'].append(dict(tool=tool,winner=swc,family=family,expert=EXPERT_MAP[family]))
    return result


class AuthorRuntime:
    def __init__(self, root):
        self.root = Path(root)
        self.files = {}
        self.modules = {}

    def functions(self, relative):
        if relative not in self.modules:
            path = self.root/relative
            data = path.read_bytes()
            self.files[relative] = hashlib.sha256(data).hexdigest()
            namespace = dict(__file__=str(path), os=os, re=re, json=json, logging=logging,
                time=time, Counter=Counter, defaultdict=defaultdict, V_NULL='v_null', MAX_TOKENS=4096,
                openai=SimpleNamespace(error=SimpleNamespace(OpenAIError=Exception)))
            nodes = [n for n in ast.parse(data).body if isinstance(n, ast.FunctionDef)]
            exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), namespace)
            self.modules[relative] = namespace
        return self.modules[relative]

    def chunks(self, compiler_ast):
        wrapper = {'sources': {'code.sol': {'AST': copy.deepcopy(compiler_ast)}}}
        self.functions('smartbugs_curated/sol_process/solc-analysis.py')['remove_unwanted_content'](wrapper)
        return self.functions('smartbugs_curated/sol_process/solc-process.py')['split_content'](
            json.dumps(wrapper, indent=4))

    def winner(self, winners):
        # Author order matters for equal floating-point totals.
        return self.functions(ONE_SHOT+'Weighted_Integration.py')['select_final_vulnerability'](
            {name: winners.get(name) or [] for name in TOOLS})

    def winner3(self, winners):
        return self.functions(WI3_SOURCE)['select_final_vulnerability'](
            *(winners.get(t) or [] for t in MAIN_TOOLS))


class _Abort(BaseException):
    """Escape author's broad Exception handlers; never turn transport failure into a vote."""
    def __init__(self, reason, status='incomplete'):
        super().__init__(reason)
        self.status = status


def analyze_original_report(record, *, author_root, native_reports, tokenizer, model, api_base,
        temperature=1, context_window=98304, max_output_tokens=8192, thinking_token_budget=2048,
        total_budget=1048576, timeout=1200, transport=None, on_progress=None, log=None,
        profile='elsa_original_wi7', feature_input=None):
    if profile not in ('elsa_original_wi7',COT_OS):raise ValueError('Unknown ELSA profile')
    cot=profile==COT_OS
    tools=MAIN_TOOLS if cot else TOOLS
    directory=COT if cot else ONE_SHOT
    temperature = validate_temperature(temperature)
    if (type(max_output_tokens) is not int or max_output_tokens <= 0
            or type(thinking_token_budget) is not int or not 0 <= thinking_token_budget < max_output_tokens):
        raise ValueError('Invalid output/thinking limits')
    if not re.fullmatch(r'c\d{3}', record['id']) or record.get('dependencies'):
        raise ValueError('Original run requires anonymous single-file contract IDs')
    if set(native_reports) != set(tools):
        raise ValueError('All profile native statuses must be explicit')
    runtime = AuthorRuntime(author_root)
    budget = TokenBudget(total_budget, context_window)
    result = dict(id=record['id'], mode=profile, model=model, temperature=temperature,
        tokenizer_sha256=tokenizer.fingerprint, source_material_sha256=source_material_sha256(record),
        api_base=api_base, status='incomplete', findings=[], author_winner=None,
        thinking_token_budget=thinking_token_budget, native_reports=copy.deepcopy(native_reports),
        structure=dict(chunks=[], summaries=[]), tools={t:dict(winner=None, responses=[],
            status='pending' if native_reports[t]['available'] else 'unavailable') for t in tools},
        method_meta=dict(name='ELSA-CoT-OS-fixed-experts' if cot else 'ELSA-original-OneShot-WI7', author_root=str(author_root),
            tools=list(tools), trials_per_round=3, max_rounds=5, matched_reproduction=False),
        upstream_cost=dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)))
    phase, current_tool = 'elsa_structure_summary', None

    def publish():
        result['ledger'] = copy.deepcopy(budget.ledger)
        result['calls'] = len(budget.ledger)
        known = {k:sum(e['usage'][k] for e in budget.ledger if e.get('usage') is not None)
                 for k in ('input_tokens','output_tokens')}
        unknown = any(e.get('usage') is None for e in budget.ledger)
        result.update(known_usage=known, usage=None if unknown else known.copy(),
            all_calls_total_tokens=None if unknown else sum(known.values()),
            budget=dict(limit=total_budget, context_window=context_window, charged_tokens=budget.charged,
                        usage_unknown=unknown), author_files=copy.deepcopy(runtime.files))
        if on_progress:
            on_progress(copy.deepcopy(result))

    def create(**author_payload):
        output = min(max_output_tokens, 1024+thinking_token_budget) if current_tool is None else max_output_tokens
        payload = dict(author_payload, model=model, temperature=temperature,
                       max_tokens=output, thinking_token_budget=thinking_token_budget)
        count = tokenizer.count(payload['messages'])
        if count+output > context_window:
            raise _Abort('complete_author_request_exceeds_context')
        if not budget.can_call(count, output):
            raise _Abort('author_request_exceeds_remaining_sample_budget')
        call_phase=phase
        if cot and current_tool is not None:
            stage=len(result['tools'][current_tool]['responses'])%3
            call_phase=('elsa_cot_inspiration','elsa_cot_analysis','elsa_cot_simulation')[stage]
        budget.start(call_phase, payload['messages'], count, output)
        entry=budget.ledger[-1]
        entry.update(payload=copy.deepcopy(payload), request_sha256=digest(payload), tool=current_tool)
        publish()
        try:
            response=(transport or _request)(api_base, payload, timeout)
            entry['response']=copy.deepcopy(response)
            usage=response.get('usage') or {}
            budget.finish(dict(input_tokens=usage.get('prompt_tokens'), output_tokens=usage.get('completion_tokens')))
            if entry['usage'] is None:
                raise ValueError('unknown_actual_token_usage')
            if (entry['usage']['input_tokens'] != count or entry['usage']['output_tokens'] > output
                    or budget.charged > total_budget or response.get('model') != model):
                raise ValueError('model_or_token_accounting_mismatch')
            choices=response.get('choices')
            if not isinstance(choices,list) or len(choices)!=1 or choices[0].get('finish_reason')!='stop':
                raise ValueError('truncated_or_invalid_response')
            content=choices[0]['message'].get('content')
            if not isinstance(content,str) or not content.strip():
                raise ValueError('empty_final_content')
            entry['status']='ok'
            if current_tool is not None:
                result['tools'][current_tool]['responses'].append(content.strip())
        except Exception as error:
            if entry['status']=='pending':
                budget.finish(None)
            entry.update(status='failed', error=str(error))
            raise _Abort(str(error),'failed') from error
        publish()
        return response

    bridge=SimpleNamespace(ChatCompletion=SimpleNamespace(create=create),
                           error=SimpleNamespace(OpenAIError=Exception))
    def check_native(info):
        try:
            actual=hashlib.sha256(Path(info['path']).read_bytes()).hexdigest()
            if actual!=info['filtered_sha256']:
                raise ValueError('changed filtered report')
        except (OSError,KeyError,ValueError) as error:
            raise _Abort('native_report_integrity: '+str(error),'failed') from error

    try:
        with contextlib.redirect_stdout(log if log is not None else io.StringIO()):
            if cot:
                expected=Path(author_root)/'result/key_feature_extract/combine'/(record['id']+'.sol.txt')
                try:
                    if (not feature_input or Path(feature_input['path']).resolve()!=expected.resolve()
                            or hashlib.sha256(expected.read_bytes()).hexdigest()!=feature_input['sha256']):
                        raise ValueError('missing or changed feature file')
                except (OSError,KeyError,ValueError) as error:
                    raise _Abort('feature_integrity: '+str(error),'failed') from error
                result['feature_input']=copy.deepcopy(feature_input)
            if not any(r['available'] for r in native_reports.values()):
                raise _Abort('no_available_native_reports')
            native_inputs={}
            for tool,info in native_reports.items():
                if not info['available']:
                    continue
                check_native(info)
                module=runtime.functions(directory+tool+'.py')
                native=module['read_'+tool+'_result'](info['path'])
                if native:
                    native_inputs[tool]=native
                else:
                    result['tools'][tool]['status']='empty_filtered_report'
            if not native_inputs:
                raise _Abort('no_nonempty_native_reports')
            compiler=(record.get('compiler_ast') or {}).get('ast')
            if not isinstance(compiler,dict) or not compiler:
                raise _Abort('missing_compiler_ast')
            cleaner=runtime.functions(directory+'mythril.py')['clean_solidity_comments']
            source=cleaner(record['source'])
            if len(source)>12000:
                alias=Path(author_root)/'datasets/smartbugs_curated_compress'/(record['id']+('.sol' if cot else '.sol.sol'))
                if not alias.is_file() or not alias.read_text().strip():
                    raise _Abort('missing_source_matched_compression_alias')
                result['compression_alias_sha256']=hashlib.sha256(alias.read_bytes()).hexdigest()
            chunks=runtime.chunks(compiler)
            result['structure']['chunks']=chunks
            module=runtime.functions('smartbugs_curated/sol_process/solc-process.py')
            module['openai']=bridge
            for chunk in chunks:
                summary=module['summarize_content'](chunk)
                if not isinstance(summary,str) or not summary.strip():
                    raise _Abort('empty_structure_summary','failed')
                result['structure']['summaries'].append(summary)
            structure='\n\n'.join(result['structure']['summaries']).strip()
            result['structure']['text']=structure
            phase='elsa_one_shot_trial'
            for current_tool in tools:
                info=native_reports[current_tool]
                if current_tool not in native_inputs:
                    continue
                check_native(info)
                module=runtime.functions(directory+current_tool+'.py')
                module['openai']=bridge
                native=native_inputs[current_tool]
                result['tools'][current_tool]['native_input']=native
                winner=module['analyze_with_gpt_until_consensus'](
                    native,source,structure,record['id'] if cot else record['id']+'.sol')
                result['tools'][current_tool].update(winner=sorted(winner),status='ok')
                publish()
            if not any(t['status']=='ok' for t in result['tools'].values()):
                raise _Abort('no_completed_tool_consensus')
            result['status']='ok'
            if not cot:
                winner=runtime.winner({t:result['tools'][t]['winner'] for t in tools})
                if winner is not None and re.fullmatch(r'SWC-[0-9]{3}',winner) is None:
                    raise _Abort('unsupported_author_swc_format','failed')
                result['author_winner']=winner
                if winner not in (None,'SWC-000'):
                    result['findings']=[swc_finding(winner,'WI7','Unmodified author OneShot consensus and SmartBugs WI7')]
    except _Abort as error:
        result.update(status=error.status,reason=str(error),findings=[],author_winner=None)
    if cot:
        selection=select_fixed_experts(result['tools'])
        result.update(os_selection=selection,findings=selection['findings'])
        valid={t:s['winner'] for t,s in result['tools'].items() if s['status']=='ok'
               and isinstance(s['winner'],list) and len(s['winner'])<=1
               and all(isinstance(w,str) and re.fullmatch(r'SWC-[0-9]{3}',w) for w in s['winner'])}
        result['wi3_winner']=runtime.winner3(valid)
        result['method_meta'].update(expert_map_sha256=digest(EXPERT_MAP),family_policy=FAMILY_POLICY,
            selection='post_consensus_all_targets',wi3_source=WI3_SOURCE,investigator_designed_mapping=True)
        if result['status']=='ok' and (selection['unassessed_families'] or selection['unsupported_winners']):
            result.update(status='incomplete',reason='unassessed_families_or_unsupported_winners')
    publish()
    return result
