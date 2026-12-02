"""Compact model-visible output syntax, derived from the actual validator.

This deliberately is not a replacement JSON schema: citation enums, positional
witness constraints and assessment-state correlations remain in response_format.
The summary preserves field shapes and claim alternatives without expanding
every legal evidence list into the prompt.
"""
from contract_evidence.common.schema import dumps


_MEANINGS = {
    'risk_observation': 'Short factual description of the bound risk or its unresolved relationship.',
    'risk_status': 'Risk assessment enum; keep the factual description in risk_observation.',
    'risk_evidence': 'Evidence IDs supporting the risk assessment.',
    'protection_observation': 'Short factual description of applicable protection or its unresolved relationship.',
    'protection_status': 'Protection assessment enum; keep the factual description in protection_observation.',
    'protection_evidence': 'Evidence IDs supporting the protection assessment.',
    'verdict': 'Candidate assessment result.',
    'evidence': 'Evidence IDs supporting the overall candidate assessment.',
    'reason': 'Short factual explanation connecting the assessments to the verdict.',
    'missing': 'Decisive requests from decisive_gap_options, with kind, evidence_id and affects; otherwise [].',
}

_INSTRUCTIONS = (
    'Return only one JSON object with the root shape below: checks is an object keyed by every listed '
    'candidate ID, each value an assessment object. No prediction field or extra root keys. '
    'Every assessment requires the shared assessment fields plus its candidate_fields, if listed. '
    'Observations are factual descriptions, not status enums, instructions or JSON-format discussion. '
    'Use short complete strings matching the shown patterns. This is output syntax guidance, not evidence '
    'or a verdict recommendation, and not a validator. Enums below summarize available branches; values '
    'are not independent choices. Actual state combinations, citation permissions, required witnesses '
    'and decisive-gap rules remain unchanged. ID arrays use the supplied candidate bindings and permissions; '
    'claim alternatives keep their mechanism-specific fields. Do not return this guidance object.'
)


def _branches(nodes):
    for node in nodes:
        if not isinstance(node, dict):
            continue
        if 'anyOf' in node:
            yield from _branches(node['anyOf'])
        else:
            yield node


def _unique(values):
    return list({dumps(value): value for value in values}.values())


def _shape(nodes, *, field=None, id_items=False):
    """Project schema shapes, dropping only verbose ID/gap choice expansions."""
    nodes = list(_branches(nodes))
    if not nodes:
        return False
    kinds = {node.get('type') for node in nodes}
    if kinds == {'array'}:
        result = dict(type='array', minItems=min(node.get('minItems', 0) for node in nodes))
        if all('maxItems' in node for node in nodes):
            result['maxItems'] = max(node['maxItems'] for node in nodes)
        items = [item for node in nodes for item in
                 [*node.get('prefixItems', []), node.get('items', False)]]
        # Prefix positions encode witness permutations or exact bound ID lists.
        # Their IDs already occur on the candidate card; describe string items
        # here without re-enumerating those permissions or valid combinations.
        result['items'] = _shape(items, id_items=True)
        return result
    if kinds == {'string'}:
        result = dict(type='string')
        if not id_items and field not in ('kind', 'evidence_id') and all('enum' in node for node in nodes):
            result['enum'] = list(dict.fromkeys(value for node in nodes for value in node['enum']))
        patterns = {node.get('pattern') for node in nodes}
        if len(patterns) == 1 and None not in patterns:
            result['pattern'] = next(iter(patterns))
        return result
    choices = []
    for node in nodes:
        if node.get('type') == 'object':
            # Keep each object's scalar constants together. In particular the
            # reentry mechanism, loss_condition and protection_relation must
            # not become three independent merged enums.
            choice = dict(type='object', required=list(node['required']),
                          properties={key: _shape([value], field=key)
                                      for key, value in node['properties'].items()},
                          additionalProperties=node.get('additionalProperties', True))
        else:
            raise ValueError('Unsupported grounded response field shape')
        choices.append(choice)
    choices = _unique(choices)
    return choices[0] if len(choices) == 1 else dict(anyOf=choices)


def response_contract(response_format):
    """Describe the current request's fields without mutating its output schema."""
    root = response_format['json_schema']['schema']
    checks = root['properties']['checks']['properties']
    candidates = {cid: list(_branches([schema])) for cid, schema in checks.items()}
    all_choices = [choice for choices in candidates.values() for choice in choices]
    common = [key for key in _MEANINGS
              if all_choices and all(key in choice['required'] for choice in all_choices)]
    properties = {key: _shape([choice['properties'][key] for choice in all_choices], field=key)
                  for key in common}
    for key, shape in properties.items():
        shape['description'] = _MEANINGS[key]
    result = dict(instructions=_INSTRUCTIONS, root=dict(checks={cid: 'assessment' for cid in checks}),
                  assessment=dict(type='object', required=common, properties=properties))
    extras = {}
    for cid, choices in candidates.items():
        keys = list(dict.fromkeys(key for choice in choices for key in choice['properties']
                                  if key not in common))
        if keys:
            extras[cid] = dict(type='object',
                required=[key for key in keys if all(key in choice['required'] for choice in choices)],
                properties={key: _shape([choice['properties'][key] for choice in choices
                                         if key in choice['properties']], field=key) for key in keys})
    if extras:
        result['candidate_fields'] = extras
    slots = {}
    for cid, choices in candidates.items():
        for choice in choices:
            if choice['properties']['protection_status'].get('enum') != ['blocks']:
                continue
            for node in _branches([choice['properties']['protection_evidence']]):
                prefix = node.get('prefixItems', [])
                if len(prefix) > 3 and len(prefix) == node.get('minItems') == node.get('maxItems'):
                    groups = [list(item['enum']) for item in prefix]
                    if cid in slots and slots[cid] != groups:
                        raise ValueError('Inconsistent long protection witness slots')
                    slots[cid] = groups
    if slots:
        result['protection_witness_slots'] = slots
    return result
