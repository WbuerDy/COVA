"""One fixed final classifier call; failures and unknown token use are explicit."""
import json
import os
import urllib.error
import urllib.request

from contract_evidence.common.schema import digest, strict_json


def parse_prediction(text, package):
    value = strict_json(text)
    if not isinstance(value, dict) or set(value) != {'label', 'evidence', 'location'}:
        raise ValueError('Expected exactly label, evidence and location')
    if not isinstance(value['label'], str) or value['label'] not in package['labels']:
        raise ValueError('Prediction must be one configured label')
    for field, allowed in (('evidence', package['allowed_evidence']), ('location', package['allowed_locations'])):
        values = value[field]
        if (not isinstance(values, list) or any(not isinstance(v, str) or v not in allowed for v in values)
                or len(values) != len(set(values))):
            raise ValueError('Invalid packaged ' + field + ' references')
    return value


def validate_package(package):
    if digest({k: v for k, v in package.items() if k != 'package_sha256'}) != package.get('package_sha256'):
        raise ValueError('Prepared package hash mismatch')
    if not isinstance(package.get('model'), str) or not package['model']:
        raise ValueError('Prepare with an explicit fixed model before inference')
    if package['mode'] != 'full' and package['input_tokens'] > package['input_budget']:
        raise ValueError('Prepared input exceeds budget')


def reservation(package):
    """Reserve the declared bound, not merely this client's token estimate."""
    return (package['input_tokens'] if package['mode'] == 'full' else package['input_budget']) + package['max_output_tokens']


def _request(api_base, payload, timeout):
    url = api_base.rstrip('/') + '/chat/completions'
    headers = {'Content-Type': 'application/json'}
    if os.environ.get('MODEL_API_KEY'):
        headers['Authorization'] = 'Bearer ' + os.environ['MODEL_API_KEY']
    request = urllib.request.Request(url, json.dumps(payload).encode(), headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return strict_json(response.read().decode())
    except urllib.error.HTTPError as error:
        # Preserve the server's diagnostic without retrying or treating a
        # rejected request as zero usage. Callers retain their pending ledger.
        detail = error.read(65536).decode('utf-8', errors='replace')
        raise OSError(f'HTTP {error.code}: {detail or error.reason}') from error


def predict(package, api_base, timeout=120, transport=None):
    validate_package(package)
    payload = dict(model=package['model'], messages=package['messages'], temperature=0,
                   max_tokens=package['max_output_tokens'])
    result = dict(id=package['id'], mode=package['mode'], model=package['model'],
                  material_sha256=package['material_sha256'], request_sha256=package['request_sha256'],
                  package_sha256=package['package_sha256'], status='failed', prediction=None,
                  usage=None, calls=1, upstream_cost=package.get('upstream_cost'),
                  coverage=package['coverage'], output_limit=package['max_output_tokens'],
                  input_budget=package['input_budget'], labels_sha256=digest(package['labels']),
                  tokenizer_sha256=package.get('tokenizer_sha256'))
    try:
        response = (transport or _request)(api_base, payload, timeout)
        result['raw_response'] = response
        usage = response.get('usage', {})
        input_tokens, output_tokens = usage.get('prompt_tokens'), usage.get('completion_tokens')
        if type(input_tokens) is int and input_tokens >= 0 and type(output_tokens) is int and output_tokens >= 0:
            result['usage'] = dict(input_tokens=input_tokens, output_tokens=output_tokens)
        # A malformed response still consumed a call; retain usage before parsing.
        if result['usage'] is None:
            raise ValueError('Server did not report actual token usage')
        if package['mode'] != 'full' and input_tokens > package['input_budget']:
            raise ValueError('Server input tokens exceeded budget; check server chat template')
        if output_tokens > package['max_output_tokens']:
            raise ValueError('Server output exceeded fixed output limit')
        if response.get('model') != package['model']:
            raise ValueError('Server returned a different model ID')
        choices = response.get('choices', [])
        if len(choices) != 1 or choices[0].get('finish_reason') != 'stop':
            raise ValueError('Incomplete or multiple classifier responses')
        prediction = parse_prediction(choices[0]['message']['content'], package)
        result.update(status='ok', prediction=prediction)
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, OSError) as error:
        result['error'] = str(error)
    return result
