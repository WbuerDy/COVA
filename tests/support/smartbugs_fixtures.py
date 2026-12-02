"""Pinned source fixtures; never recreate missing historical experiment wrappers."""
from tests.support.paths import PROJECT_ROOT
import hashlib
import json


ROOT = PROJECT_ROOT
FIXTURES = PROJECT_ROOT / 'tests/fixtures/smartbugs-source-regressions'
PROVENANCE = json.loads((FIXTURES / 'provenance.json').read_text())


def _read_verified(path, expected_sha256):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError(f'Frozen SmartBugs fixture changed: {path}')
    return json.loads(data)


def _reject_gold(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if key in ('truth', 'truth_labels', 'gold', 'gold_label', 'gold_labels', 'expected_verdict'):
                raise ValueError(f'Gold-bearing field in source fixture: {key}')
            _reject_gold(child)
    elif isinstance(value, list):
        for child in value:
            _reject_gold(child)


def _source_fixture(name):
    value = _read_verified(FIXTURES / name, PROVENANCE['files'][name]['sha256'])
    _reject_gold(value)
    return value


def frozen_verifier_input(sample_id):
    """Return a fresh exact copy of a preserved source-only verifier input."""
    if sample_id not in ('c022', 'c027', 'c059'):
        raise ValueError(f'No preserved verifier-input fixture: {sample_id}')
    return _source_fixture(f'{sample_id}-verifier-input.json')


def legacy_c103_source_fixture():
    """Prepared-corpus source/AST, explicitly not the missing verifier wrapper."""
    return _source_fixture('c103-legacy-argument-source.json')


def frozen_label_configuration():
    """Only the two preserved fields consumed by these regression tests."""
    return _source_fixture('label-configuration.json')


def author_ast_records():
    """Read the exact original-records copy and expose only the AST test fields."""
    entry = PROVENANCE['author_ast_records']
    rows = _read_verified(ROOT / entry['path'], entry['sha256'])
    return [{'id': row['id'], 'compiler_ast': row['compiler_ast']} for row in rows]
