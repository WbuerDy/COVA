"""Stateless structured review requests through the OpenCode Go Responses API."""
from hashlib import sha256
import json
import math
from pathlib import Path
import re
from urllib import error, request
from uuid import uuid4

from contract_evidence.common.schema import strict_json

API_URL = 'https://opencode.ai/inference/go/openai/v1/responses'
DEFAULT_MODEL = 'gpt-5.6-luna'


def _request_bytes(model, messages, schema, output_limit, reasoning_effort):
    if not isinstance(model, str) or not model or type(output_limit) is not int or output_limit <= 0:
        raise ValueError('An explicit model and positive output limit are required')
    if reasoning_effort not in ('none', 'minimal', 'low', 'medium', 'high', 'xhigh'):
        raise ValueError('Unsupported reasoning effort')
    if not isinstance(schema, dict) or schema.get('type') != 'object':
        raise ValueError('Structured review needs an object schema')
    payload = dict(model=model, input=messages, store=False, max_output_tokens=output_limit,
                   reasoning={'effort': reasoning_effort},
                   text={'format': {'type': 'json_schema', 'name': 'elsa_review', 'strict': True, 'schema': schema}})
    return json.dumps(payload, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(',', ':')).encode()


def request_fingerprint(model, messages, schema, output_limit, *, reasoning_effort='low'):
    return sha256(_request_bytes(model, messages, schema, output_limit, reasoning_effort)).hexdigest()


def parse_response(response, model, output_limit):
    """Normalize an actual provider receipt without network access."""
    if not isinstance(response, dict):
        raise ValueError('Expected an OpenCode Go response object')
    returned = response.get('model')
    if (not isinstance(returned, str)
            or (returned != model and not re.fullmatch(re.escape(model) + r'-\d{4}-\d{2}-\d{2}', returned))):
        raise ValueError('OpenCode Go returned a different model')
    response_id = response.get('id')
    if not isinstance(response_id, str) or not response_id:
        raise ValueError('OpenCode Go response has no identifier')
    usage = response.get('usage')
    if not isinstance(usage, dict):
        raise ValueError('OpenCode Go did not report token usage')
    used_in, used_out = usage.get('input_tokens'), usage.get('output_tokens')
    if type(used_in) is not int or used_in < 0 or type(used_out) is not int or used_out < 0:
        raise ValueError('OpenCode Go did not report valid token usage')
    if used_out > output_limit:
        raise ValueError('OpenCode Go exceeded the reserved output budget')

    parts = []
    refused = False
    output = response.get('output')
    if not isinstance(output, list):
        raise ValueError('Invalid OpenCode Go output inventory')
    for item in output:
        if not isinstance(item, dict):
            raise ValueError('Invalid OpenCode Go output item')
        if item.get('type') != 'message':
            continue
        content = item.get('content')
        if item.get('role') != 'assistant' or not isinstance(content, list):
            raise ValueError('Invalid OpenCode Go assistant message')
        for part in content:
            if not isinstance(part, dict):
                raise ValueError('Invalid OpenCode Go content part')
            if part.get('type') == 'refusal':
                refused = True
            elif part.get('type') == 'output_text':
                if not isinstance(part.get('text'), str):
                    raise ValueError('Invalid OpenCode Go text')
                parts.append(part['text'])
    raw = ''.join(parts)
    if refused:
        finish, failure = 'refusal', 'model_refusal'
    elif response.get('status') != 'completed':
        detail = response.get('incomplete_details') or {}
        if not isinstance(detail, dict):
            raise ValueError('Invalid OpenCode Go completion status details')
        finish = 'length' if detail.get('reason') == 'max_output_tokens' else 'incomplete'
        failure = 'incomplete_response'
    elif not raw.strip():
        finish, failure = 'empty', 'empty_response'
    else:
        finish, failure = 'stop', None
    return dict(raw=raw, response=response, finish_reason=finish, input_tokens=used_in,
                output_tokens=used_out, error=failure, model=returned, response_id=response_id)


class _NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class OpenCodeGo:
    """Use separate routing sessions while submitting every review as an independent request."""

    def __init__(self, model=DEFAULT_MODEL, key_path=None, timeout=90, reasoning_effort='low'):
        if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError('OpenCode Go timeout must be positive')
        self.model = model
        self.timeout = timeout
        self.reasoning_effort = reasoning_effort
        key_file = Path(key_path) if key_path is not None else Path.home()/'.config/elsa/opencode-go.key'
        self._key = key_file.read_text(encoding='utf-8').strip()
        if not self._key or any(c.isspace() or not 33 <= ord(c) <= 126 for c in self._key):
            raise ValueError('OpenCode Go credential file must contain a single API token')
        self._namespace = uuid4().hex
        self._opener = request.build_opener(_NoRedirect())

    def complete(self, messages, schema, output_limit, *, conversation):
        if not isinstance(conversation, str) or not conversation:
            raise ValueError('An OpenCode Go routing session needs a conversation identifier')
        body = _request_bytes(self.model, messages, schema, output_limit, self.reasoning_effort)
        session = sha256(f'{self._namespace}:{conversation}'.encode()).hexdigest()
        wire = request.Request(API_URL, data=body,
                               headers={'Authorization': f'Bearer {self._key}', 'Content-Type': 'application/json',
                                        'User-Agent': 'ELSA-Experiment/1.0', 'x-opencode-session': f'ses_{session}'})
        try:
            with self._opener.open(wire, timeout=self.timeout) as response:
                value = strict_json(response.read().decode('utf-8'))
        except error.HTTPError as exc:
            with exc:
                detail = exc.read(8192).decode('utf-8', errors='replace').replace(self._key, '[REDACTED]')
            raise OSError(f'OpenCode Go HTTP {exc.code}: {detail}') from None
        except (error.URLError, TimeoutError) as exc:
            detail = str(exc).replace(self._key, '[REDACTED]')
            raise OSError(f'OpenCode Go request failed: {detail}') from None
        return dict(parse_response(value, self.model, output_limit), prompt_sha256=sha256(body).hexdigest())
