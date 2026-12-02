"""Compile synthetic Solidity review fixtures and bind their source indices."""
from hashlib import sha256
import json
import subprocess

from contract_evidence.source.alignment_scopes import verified_ast_context
from contract_evidence.source.source_index import build_program_index
from tests.support.paths import PROJECT_ROOT


PRELUDE = '''pragma solidity ^0.8.28;
interface Peer { function record(uint n) external; }
'''


def compile_review_context(body):
    source = PRELUDE + body
    standard = {'language': 'Solidity', 'sources': {'example.sol': {'content': source}},
                'settings': {'outputSelection': {'*': {'': ['ast']}}}}
    cmd = PROJECT_ROOT / '.local-runtime/solcx/solc-v0.8.28'
    proc = subprocess.run([str(cmd), '--standard-json'], input=json.dumps(standard), text=True,
                          capture_output=True, timeout=10, check=True)
    output = json.loads(proc.stdout)
    errors = [e['formattedMessage'] for e in output.get('errors', []) if e['severity'] == 'error']
    if errors:
        raise AssertionError(errors)
    snapshot = sha256(source.encode()).hexdigest()
    artifact = {
        'ast': output['sources']['example.sol']['ast'],
        'provenance': {
            'snapshot_id': snapshot,
            'input_source': {'sha256': snapshot},
            'execution': {'returncode': proc.returncode, 'external_timeout': False},
        },
    }
    index = build_program_index(source, snapshot, artifact)
    return index, verified_ast_context(index)
