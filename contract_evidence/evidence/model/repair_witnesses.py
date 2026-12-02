"""Collect distinct source-bound corrective witnesses from a single model response."""
import json

from contract_evidence.common.schema import strict_json
from contract_evidence.evidence.model import repair_review


_WITNESS_FIELDS = {'family', 'operation', 'consequence', 'violated_property', 'correction'}


def parse_witnesses(raw, material):
    """Preserve valid witnesses in reply order, with zero-based indices for rejected rows."""
    if not isinstance(raw, (str, bytes, bytearray)):
        raise ValueError('Expected a JSON response')
    reply = strict_json(raw)
    if not isinstance(reply, dict) or set(reply) != {'findings'} or not isinstance(reply['findings'], list):
        raise ValueError('Expected a list of corrective witnesses')
    # An invalid source table invalidates the entire response, including an empty response.
    repair_review.parse('{"findings":[]}', material)
    families, rejected = {}, []
    for index, row in enumerate(reply['findings']):
        if not isinstance(row, dict) or set(row) != _WITNESS_FIELDS:
            raise ValueError(f'Incomplete corrective witness at index {index}')
        try:
            parsed = repair_review.parse(json.dumps({'findings': [row]}, ensure_ascii=False), material)
        except ValueError as error:
            rejected.append(dict(index=index, reason=str(error)))
            continue
        family = row['family']
        witnesses = families.setdefault(family, [])
        if parsed[family] not in witnesses:
            witnesses.append(parsed[family])
    return dict(families=families, rejected=rejected)
