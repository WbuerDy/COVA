"""Shared serialization and configurable target-label definitions."""
import copy
import hashlib
import json
import math

DEFAULT_LABELS = {
    'SWC-101': 'Integer overflow and underflow',
    'SWC-104': 'Unchecked call return value',
    'SWC-105': 'Unprotected Ether withdrawal',
    'SWC-107': 'Reentrancy',
    'SWC-114': 'Transaction order dependence',
    'SWC-116': 'Block timestamp dependence',
    'SWC-120': 'Weak randomness',
    'SWC-128': 'Denial of service through gas limit',
    'short_address': 'Short address / ABI input length issue (benchmark label, not an SWC ID)',
}


def dumps(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def digest(value):
    return hashlib.sha256(dumps(value).encode()).hexdigest()


def source_digest(source):
    return hashlib.sha256(source.encode()).hexdigest()


def validate_temperature(value):
    """Validate sampling without changing the numeric representation in hashes."""
    if (type(value) not in (int, float) or not 0 <= value <= 2
            or not math.isfinite(value)):
        raise ValueError('temperature must be a finite number between 0 and 2')
    return value


def validate_labels(labels):
    if (not isinstance(labels, dict) or not labels or '__failed__' in labels
            or any(not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip()
                   for k, v in labels.items())):
        raise ValueError('Nonempty explicit label definitions are required; __failed__ is reserved')
    return dict(labels)


def strict_json(text):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('Duplicate JSON key: ' + key)
            result[key] = value
        return result

    def invalid(value):
        raise ValueError('Nonfinite JSON value: ' + value)

    return json.loads(text, object_pairs_hook=pairs, parse_constant=invalid)


def object_schema(properties):
    return dict(type='object', properties=properties, required=list(properties), additionalProperties=False)


def seal_artifact(artifact, *, hash_value=digest):
    result = copy.deepcopy(artifact)
    result.pop('integrity_sha256', None)
    result['integrity_sha256'] = hash_value(result)
    return result
