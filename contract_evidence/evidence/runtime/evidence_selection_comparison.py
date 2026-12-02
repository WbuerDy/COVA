"""Versioned, source-bound comparisons of already eligible model claims.

This validates the comparison protocol, not the truth of an observation. It
never changes accepted assessments or the citations copied to a prediction.
"""
import copy
import json
import re
from functools import lru_cache

from contract_evidence.common.schema import strict_json

POLICY = 'premise_comparison_v1'
ERROR = 'invalid_supported_candidate_comparison'
OBSERVATION_PATTERN = r'^[\x20-\x7e]{1,128}$'
SEMANTIC_KINDS = frozenset(('operation', 'guard', 'control_transfer', 'function',
                           'call_relation', 'state_relation', 'library_summary'))


def citation_scope(packet, checks, data):
    """Inspect visible local counterevidence without borrowing private facts."""
    visible = {f['id'] for f in data['evidence']}
    facts = {f['id']: f for f in packet['evidence']}
    eligible = {c['candidate_id'] for c in checks if c['verdict'] == 'supported'}
    return {c['id']: [key for key in c['evidence_ids']
                     if key in visible and facts[key]['kind'] in SEMANTIC_KINDS]
            for c in packet['candidates'] if c['id'] in eligible}


def _format(scope):
    from contract_evidence.evidence.runtime.evidence_inference import _object
    if not scope or any(not ids for ids in scope.values()):
        raise ValueError(ERROR)
    fields = {}
    for cid, ids in scope.items():
        fields[cid] = _object(dict(
            premise_status=dict(type='string', enum=['established', 'unverified'], description=(
                'established means supplied facts support this hypothesis\'s specific local native-mechanism '
                'premise. It does not certify whole-program reachability, public exploitability or economic '
                'loss. unverified means that premise is not established or is questioned by local facts; '
                'missing context is not refutation. A prior supported verdict establishes eligibility only.')),
            observation=dict(type='string', pattern=OBSERVATION_PATTERN, description=(
                'Write one factual observation of 1-128 printable ASCII characters about the local '
                'mechanism premise or its evidence gap, not a chain of thought.')),
            evidence=dict(type='array', minItems=1, maxItems=3, uniqueItems=True,
                items=dict(type='string', enum=ids), description=(
                'Cite 1-3 distinct permitted semantic fact IDs for this candidate, including visible '
                'uncited local initializers or guards when relevant. Do not cite reports, missing facts, '
                'unseen/deferred facts, or another candidate\'s private facts. A function fact alone '
                'does not establish a violation; relate it to the reported operation and premise.'))))
    schema = _object(dict(comparisons=_object(fields), candidate_id=dict(type='string', enum=list(scope))))
    return dict(type='json_schema', json_schema=dict(name='supported_candidate_comparison', strict=True, schema=schema))


def instruction(schema):
    from contract_evidence.evidence.runtime.evidence_selection import INSTRUCTION
    text = INSTRUCTION.replace('Return ONLY {"candidate_id":"chosen supported ID"}.',
        'Return ONLY JSON with comparisons for every eligible candidate, followed by candidate_id.')
    text = text.replace('Protocol feedback asks for a corrected ID only.',
        'Protocol feedback asks for corrected complete comparisons and candidate_id.')
    fields = next(iter(schema['json_schema']['schema']['properties']['comparisons']['properties'].values()))['properties']
    return text + ' ' + ' '.join(f'{key}: {field["description"]}' for key, field in fields.items()) + (
        ' comparisons is an object keyed by every eligible ID listed in comparison_response_contract.comparisons.required; '
        'each value is an object containing exactly entry_fields. Return comparisons before candidate_id. '
        ' If any candidate is established, select an established candidate. If all are unverified, '
        'choose an eligible candidate under the supplied principal policy without inventing an established '
        'premise. Several established candidates may coexist. Candidate IDs, order, categories and '
        'report counts carry no priority. Preserve all accepted checks unchanged.')


def request_contract(packet, checks, labels, *, assessment_policy=None):
    """Reconstruct the exact view from full accepted checks, never saved inputs."""
    from contract_evidence.evidence.protocol.evidence_grounded import selection_data
    data = selection_data(packet, checks, labels, assessment_policy=assessment_policy)
    scope = citation_scope(packet, checks, data)
    schema = _format(scope)
    data['selection_policy'] = POLICY
    data['comparison_evidence_scope'] = copy.deepcopy(scope)
    root = schema['json_schema']['schema']
    comparisons = root['properties']['comparisons']
    fields = next(iter(comparisons['properties'].values()))
    data['comparison_response_contract'] = dict(type=root['type'], required=copy.deepcopy(root['required']),
        comparisons=dict(type=comparisons['type'], required=copy.deepcopy(comparisons['required']),
                         entry_fields=copy.deepcopy(fields['required'])),
        candidate_id=copy.deepcopy(root['properties']['candidate_id']))
    return data, schema, instruction(schema)


def template_response_format(packet):
    """Backend compatibility only: currently citable hypotheses, no verdicts.

    Runtime replaces this conservative visible packet scope with the exact
    supported set and the reconstructed selection envelope's intersection.
    Unlocated hypotheses may initially have only report/missing facts: leave
    them unrepresented in this template, never in an actual supported schema.
    Return None when there is no comparison grammar to compile.
    """
    facts = {f['id']: f for f in packet['evidence']}
    possible = {c['id']: [key for key in c['evidence_ids'] if facts[key]['kind'] in SEMANTIC_KINDS]
                for c in packet['candidates']}
    citable = {cid: ids for cid, ids in possible.items() if ids}
    return _format(citable) if citable else None


def parse_selection(text, packet, checks, labels, *, assessment_policy=None):
    from contract_evidence.evidence.runtime.evidence_selection import prediction_for
    data, _, _ = request_contract(packet, checks, labels, assessment_policy=assessment_policy)
    scope = data['comparison_evidence_scope']
    value = strict_json(text)
    if not isinstance(value, dict) or set(value) != {'comparisons', 'candidate_id'}:
        raise ValueError(ERROR)
    comparisons, chosen = value['comparisons'], value['candidate_id']
    if (not isinstance(comparisons, dict) or set(comparisons) != set(scope)
            or not isinstance(chosen, str) or chosen not in scope):
        raise ValueError(ERROR)
    for cid, claim in comparisons.items():
        if (not isinstance(claim, dict) or set(claim) != {'premise_status', 'observation', 'evidence'}
                or claim['premise_status'] not in ('established', 'unverified')
                or not isinstance(claim['observation'], str)
                or not re.fullmatch(OBSERVATION_PATTERN, claim['observation'])
                or not isinstance(claim['evidence'], list) or not 1 <= len(claim['evidence']) <= 3
                or any(not isinstance(key, str) or key not in scope[cid] for key in claim['evidence'])
                or len(set(claim['evidence'])) != len(claim['evidence'])):
            raise ValueError(ERROR)
    if (any(c['premise_status'] == 'established' for c in comparisons.values())
            and comparisons[chosen]['premise_status'] != 'established'):
        raise ValueError(ERROR)
    return prediction_for(packet, checks, labels, chosen)


def output_reserve(schema):
    """Bound a compact answer by ASCII bytes, at most one byte-level token each.

    Structural literals and IDs use their actual JSON lengths. Each observation
    character can require two bytes (quote or backslash escaping). This is more
    conservative than counting a representative sentence with the tokenizer.
    Whitespace is bounded by the compact output grammar used for qualification.
    """
    properties = schema['json_schema']['schema']['properties']
    comparisons = {}
    for cid, claim in properties['comparisons']['properties'].items():
        fields = claim['properties']
        longest = max(fields['evidence']['items']['enum'], key=lambda key: len(json.dumps(key)))
        maximum = int(re.search(r'\{1,(\d+)\}', fields['observation']['pattern']).group(1))
        comparisons[cid] = dict(premise_status=max(fields['premise_status']['enum'], key=len),
            observation='\\' * maximum, evidence=[longest] * fields['evidence']['maxItems'])
    answer = dict(comparisons=comparisons, candidate_id=max(properties['candidate_id']['enum'], key=len))
    # Reserve a terminating token in addition to the printable JSON bytes.
    return 1 + len(json.dumps(answer, ensure_ascii=True, separators=(',', ':')).encode('ascii'))


def capacity(schema, output_limit, thinking_token_budget=None):
    reserve = output_reserve(schema)
    return dict(policy='compact_ascii_byte_bound_v1', answer_reserve_tokens=reserve,
                thinking_reserve_tokens=thinking_token_budget or 0,
                required_output_tokens=reserve + (thinking_token_budget or 0),
                output_limit=output_limit)


@lru_cache(maxsize=64)
def compact_grammar(schema_json):
    """Compile printable ASCII without the backend's escaped-string regex gap.

    xgrammar's JSON-string Regex currently rejects escaped quote/backslash even
    though the decoded values satisfy this schema. Replace only this protocol's
    observation regex rules with equivalent bounded JSON character units.
    """
    import xgrammar
    grammar = str(xgrammar.Grammar.from_json_schema(schema_json, any_whitespace=False,
                                                   indent=None, separators=(',', ':')))
    target = 'Regex(' + json.dumps(OBSERVATION_PATTERN) + ', json_string=true)'
    unit = r'[\x20-\x21\x23-\x5b\x5d-\x7e]' + ' | ' + json.dumps('\\"') + ' | ' + json.dumps('\\\\')
    return grammar.replace(target, '((' + unit + '){1,128})')
