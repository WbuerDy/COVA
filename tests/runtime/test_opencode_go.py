from http.client import HTTPMessage
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from urllib.error import HTTPError
from unittest.mock import patch

from contract_evidence.runtime import opencode_go as go


MESSAGES = [{'role': 'user', 'content': 'Use the supplied output format.'}]
SCHEMA = {'type': 'object', 'properties': {'ok': {'type': 'boolean'}},
          'required': ['ok'], 'additionalProperties': False}


def response(**overrides):
    return dict(id='resp_demo', model=go.DEFAULT_MODEL, status='completed',
                usage={'input_tokens': 29, 'output_tokens': 9},
                output=[{'type': 'reasoning'}, {'type': 'message', 'role': 'assistant', 'status': 'completed',
                         'content': [{'type': 'output_text', 'text': '{"ok":true}'}]}], **overrides)


class OpenCodeGoTests(unittest.TestCase):
    def make_client(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        key = Path(folder.name) / 'key'
        key.write_text('synthetic-test-token\n')
        return go.OpenCodeGo(key_path=key, timeout=1)

    def test_credential_session_and_fingerprint(self):
        client = self.make_client()
        packed = json.dumps(response()).encode()
        with patch.object(client._opener, 'open', side_effect=lambda *a, **k: BytesIO(packed)) as send:
            first = client.complete(MESSAGES, SCHEMA, 64, conversation='unit')
            client.complete(MESSAGES, SCHEMA, 64, conversation='unit')
            client.complete(MESSAGES, SCHEMA, 64, conversation='other')
        requests = [call.args[0] for call in send.call_args_list]
        self.assertTrue(all(req.full_url == go.API_URL for req in requests))
        self.assertEqual(requests[0].get_header('Authorization'), 'Bearer synthetic-test-token')
        self.assertEqual(requests[0].get_header('User-agent'), 'ELSA-Experiment/1.0')
        sessions = [req.get_header('X-opencode-session') for req in requests]
        self.assertTrue(sessions[0].startswith('ses_'))
        self.assertEqual(sessions[0], sessions[1])
        self.assertNotEqual(sessions[0], sessions[2])
        payload = json.loads(requests[0].data)
        self.assertFalse(payload['store'])
        self.assertEqual(payload['reasoning'], {'effort': 'low'})
        self.assertEqual(payload['text']['format']['schema'], SCHEMA)
        self.assertEqual(first['prompt_sha256'], go.request_fingerprint(go.DEFAULT_MODEL, MESSAGES, SCHEMA, 64))
        self.assertEqual((first['raw'], first['finish_reason'], first['input_tokens'], first['output_tokens']),
                         ('{"ok":true}', 'stop', 29, 9))

    def test_partial_and_refused_replies_carry_usage(self):
        partial = response()
        partial.update(status='incomplete', incomplete_details={'reason': 'max_output_tokens'})
        decoded = go.parse_response(partial, go.DEFAULT_MODEL, 64)
        self.assertEqual((decoded['finish_reason'], decoded['error']), ('length', 'incomplete_response'))
        refused = response()
        refused['output'][-1]['content'] = [{'type': 'refusal', 'refusal': 'Declined'}]
        decoded = go.parse_response(refused, go.DEFAULT_MODEL, 64)
        self.assertEqual((decoded['finish_reason'], decoded['output_tokens']), ('refusal', 9))
        self.assertEqual(decoded['error'], 'model_refusal')

    def test_unknown_usage_wrong_model_and_over_budget_fail(self):
        for change in ({'usage': {}}, {'model': 'substitute'}, {'usage': {'input_tokens': 5, 'output_tokens': 65}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                go.parse_response(dict(response(), **change), go.DEFAULT_MODEL, 64)

    def test_http_error_redacts_secret_and_does_not_retry(self):
        client = self.make_client()
        error = HTTPError(go.API_URL, 429, 'rate limited', HTTPMessage(),
                          BytesIO(b'synthetic-test-token quota exceeded'))
        with patch.object(client._opener, 'open', side_effect=error) as send:
            with self.assertRaisesRegex(OSError, r'HTTP 429: \[REDACTED\] quota exceeded'):
                client.complete(MESSAGES, SCHEMA, 64, conversation='unit')
        self.assertEqual(send.call_count, 1)
