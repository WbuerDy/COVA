"""Shared primitives retain the object and serialization contracts of their users."""
import copy
import hashlib
import importlib
import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest


class SharedPrimitiveTests(unittest.TestCase):
    def module(self, name):
        self.assertIsNotNone(importlib.util.find_spec(name), 'shared primitive is not implemented')
        return importlib.import_module(name)

    def test_dict_list_walk_preserves_preorder_identity_and_ignores_tuples(self):
        walk = self.module('contract_evidence.common.trees').walk_dicts
        repeated = {'leaf': 1}
        hidden = {'tuple_only': True}
        first = {'children': [repeated, (hidden,)]}
        root = {'first': first, 'again': [repeated], 'scalar': 'text'}
        actual = list(walk(root))
        self.assertEqual(len(actual), 4)
        for got, want in zip(actual, [root, first, repeated, repeated]):
            self.assertIs(got, want)
        self.assertEqual(list(walk((hidden,))), [])
        self.assertEqual(list(walk(1)), [])
        self.assertIs(list(walk([repeated]))[0], repeated)

    def test_hash_primitives_keep_unicode_binary_and_file_contracts(self):
        hashes = self.module('contract_evidence.common.hashing')
        self.assertEqual(hashes.bytes_digest(b''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
        self.assertEqual(hashes.text_digest('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
        self.assertEqual(hashes.text_digest(b'abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
        data = 'λ\x00é'.encode()
        expected = hashlib.sha256(data).hexdigest()
        self.assertEqual(hashes.text_digest('λ\x00é'), expected)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'payload'
            path.write_bytes(data * 7)
            expected_file = hashlib.sha256(data * 7).hexdigest()
            self.assertEqual(hashes.file_digest(path), expected_file)
            for size in (1, 3, 1024):
                self.assertEqual(hashes.stream_digest(path, chunk_size=size), expected_file)
        with self.assertRaises(AttributeError):
            hashes.text_digest({'not': 'text'})
        with self.assertRaises(TypeError):
            hashes.bytes_digest('text')

    def test_object_schema_preserves_property_reference_and_required_order(self):
        schema = self.module('contract_evidence.common.schema')
        self.assertTrue(hasattr(schema, 'object_schema'), 'shared schema builder is not implemented')
        properties = {'z': {'type': 'string'}, 'a': {'type': 'integer'}}
        value = schema.object_schema(properties)
        self.assertEqual(value, {'type': 'object', 'properties': properties,
                                'required': ['z', 'a'], 'additionalProperties': False})
        self.assertIs(value['properties'], properties)
        properties['later'] = {'type': 'boolean'}
        self.assertIn('later', value['properties'])
        self.assertEqual(value['required'], ['z', 'a'])

    def test_seal_copies_nested_artifact_and_replaces_old_integrity(self):
        schema = self.module('contract_evidence.common.schema')
        self.assertTrue(hasattr(schema, 'seal_artifact'), 'shared artifact seal is not implemented')
        artifact = {'items': [{'name': 'λ'}], 'integrity_sha256': 'stale'}
        original = copy.deepcopy(artifact)
        hashed = []
        def digest(value):
            hashed.append(copy.deepcopy(value))
            return 'new-digest'
        sealed = schema.seal_artifact(artifact, hash_value=digest)
        self.assertEqual(hashed, [{'items': [{'name': 'λ'}]}])
        self.assertEqual(sealed, {'items': [{'name': 'λ'}], 'integrity_sha256': 'new-digest'})
        sealed['items'][0]['name'] = 'changed'
        self.assertEqual(artifact, original)

    def test_direct_accounting_publishes_independent_snapshots_and_unknown_usage(self):
        refresh = self.module('contract_evidence.runtime.accounting').refresh_direct
        budget = SimpleNamespace(ledger=[{'usage': {'input_tokens': 4, 'output_tokens': 2}}], charged=6)
        result = {'status': 'pending'}
        seen = []
        refresh(result, budget, total_budget=100, context_window=50, on_progress=seen.append)
        self.assertEqual(result['usage'], {'input_tokens': 4, 'output_tokens': 2})
        self.assertEqual(result['all_calls_total_tokens'], 6)
        self.assertEqual(result['budget'], {'limit': 100, 'context_window': 50, 'charged_tokens': 6, 'upstream_known': True})
        self.assertEqual(result['calls'], 1)
        budget.ledger[0]['usage']['input_tokens'] = 9
        result['ledger'][0]['usage']['output_tokens'] = 100
        self.assertEqual(seen[0]['ledger'][0]['usage'], {'input_tokens': 4, 'output_tokens': 2})
        budget.ledger.append({'usage': None})
        refresh(result, budget, total_budget=100, context_window=50, on_progress=seen.append)
        self.assertIsNone(result['usage'])
        self.assertIsNone(result['all_calls_total_tokens'])
        self.assertEqual(result['calls'], 2)
        self.assertEqual(seen[0]['calls'], 1)
