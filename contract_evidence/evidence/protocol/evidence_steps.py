"""Protocol v5 execution observations; no source or new detectors.

Complete inventories are fixed facts, not a model memory exercise. Optional
references remain model choices; exact repetitions do not add evidence.
"""
import copy
import jsonschema

from contract_evidence.common.schema import strict_json,dumps

from contract_evidence.evidence.protocol import _execution_steps as _shared
from contract_evidence.evidence.protocol._execution_steps import (
    _COMMON, _TAIL, _ARITHMETIC_STEPS, _CALL_STEPS, _CONDITION_CALL_STEPS)

# Keep the independently patchable version dictionaries.
_RULES = dict(_shared._RULES)
_EFFECTS = dict(_shared._EFFECTS)


def instruction(packet):
    return _shared.instruction(packet, _observations, common=_COMMON, rules=_RULES, tail=_TAIL,
        arithmetic_steps=_ARITHMETIC_STEPS, call_steps=_CALL_STEPS, condition_call_steps=_CONDITION_CALL_STEPS)


def _array(ids,*,complete=False):
    return _shared.array_schema(ids, complete=complete, prefix_items=True)


def _observations(packet,candidate):
    return _shared.observations(packet, candidate, _array)


def output_reserve(packet):
    """Add a conservative character bound for required trace IDs beyond three."""
    return _shared.output_reserve(packet, _observations)


def response_format(packet,labels):
    from contract_evidence.evidence.runtime.evidence_inference import response_format as legacy,_object
    return _shared.response_format(packet, labels, legacy=legacy, object_schema=_object,
        observations=_observations, effects=_EFFECTS, copy_api=copy)


def parse_checks(text,packet,labels):
    from contract_evidence.evidence.runtime.evidence_inference import parse_joint
    value=strict_json(text)
    try:jsonschema.validate(value,response_format(packet,labels)['json_schema']['schema'])
    except jsonschema.ValidationError as error:raise ValueError('invalid_semantic_steps') from error
    for cid,check in value['checks'].items():
        # Schema validation above checks ORIGINAL lengths, scope and required
        # complete inventories. Only redundant optional references normalize.
        for key,refs in check.items():
            if isinstance(refs,list) and key!='missing':
                check[key]=list(dict.fromkeys(refs))
    return _shared.parse_result(value, packet, labels, parse_joint=parse_joint, dumps=dumps)
