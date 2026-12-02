import copy
import unittest

from contract_evidence.collection.declaration_witnesses import collect_declaration_witnesses
from contract_evidence.common.schema import digest, source_digest
from contract_evidence.compiler.compiler_ast import SCHEMA, seal


def record(pragmas, version='0.8.4', kind='contract', dependency_pin=False):
    def unit(path, source_id, directives, kind):
        prefix = '// Solidity 编译器\n'
        source = prefix + ''.join('  pragma solidity ' + expr + '; // build\n' for expr in directives)
        source += kind + ' Example {}\n'
        nodes = []
        for line in source.splitlines(keepends=True):
            start = len(source[:source.index(line)].encode()) + len(line) - len(line.lstrip())
            if line.strip().startswith('pragma'):
                expr = line.strip().split('solidity ')[1].split(';')[0]
                nodes.append(dict(id=len(nodes)+1, nodeType='PragmaDirective', literals=['solidity', expr],
                                  src=f'{start}:{len(line.strip().split(";")[0])+1}:{source_id}'))
        nodes.append(dict(nodeType='ContractDefinition', contractKind=kind, abstract=False,
                          fullyImplemented=True, src=f'{source.index(kind+" Example")}:1:{source_id}'))
        tree = dict(id=42, nodeType='SourceUnit', nodes=nodes, src=f'0:{len(source.encode())}:{source_id}')
        return source, dict(ast=tree, ast_sha256=digest(tree), source_id=source_id,
                            snapshot_id=source_digest(source))
    source, entry = unit('Main.sol', 0, pragmas, kind)
    files = {'Main.sol':entry}
    dependencies = {}
    if dependency_pin:
        dependencies['Build.sol'], files['Build.sol'] = unit('Build.sol', 1, [version], 'library')
    artifact = dict(schema=SCHEMA, status='ok', primary_file='Main.sol', files=files, diagnostics=[],
                    provenance=dict(execution={'returncode':0}, compiler={'version':version},
                                    inputs={p:{'sha256':v['snapshot_id']} for p,v in files.items()}))
    return dict(source=source, filename='Main.sol', dependencies=dependencies, compiler_ast=seal(artifact),
                evidence=[], tool_runs=[])


def slither(raw, text, *, anchored=False):
    snapshot = source_digest(raw['source'])
    start, length, _ = map(int, raw['compiler_ast']['files']['Main.sol']['ast']['nodes'][0]['src'].split(':'))
    fp = digest(text)
    finding = dict(id='diagnostic', tool_run_id='lint-run', detector='solc-version', source='slither',
                   status='ok', file='Main.sol', snapshot_id=snapshot, description=text,
                   normalization={'raw_finding_sha256': fp})
    if anchored:
        finding.update(lines=[2], source_byte_range={'start':start, 'length':length})
    raw['evidence'] = [finding]
    raw['tool_runs'] = [dict(id='lint-run', tool='slither', status='ok', returncode=0, executed=True,
                             scope={'files':['Main.sol']}, finding_audit=[dict(report_id='diagnostic',
                             detector='solc-version', disposition='retained', raw_finding_sha256=fp)])]


CODES = {'SWC-102','SWC-103'}


class DeclarationWitnessTests(unittest.TestCase):
    def test_floating_bound_by_byte_offset_and_actual_quote(self):
        raw = record(['>=0.8.0 <0.9.0'])
        self.assertEqual(collect_declaration_witnesses(raw, {'SWC-101'}), [])
        witness, = collect_declaration_witnesses(raw, CODES)
        self.assertEqual(witness['snapshot_id'], source_digest(raw['source']))
        self.assertEqual(witness['compilation_id'], raw['compiler_ast']['integrity_sha256'])
        self.assertEqual((witness['category'], witness['file'], witness['line'], witness['quote']),
                         ('SWC-103', 'Main.sol', 2, '  pragma solidity >=0.8.0 <0.9.0; // build'))

    def test_source_graph_pin_singleton_caret_and_reusable_units(self):
        self.assertFalse(collect_declaration_witnesses(record(['^0.8.0'], dependency_pin=True), CODES))
        self.assertFalse(collect_declaration_witnesses(record(['^0.0.4'], '0.0.4'), CODES))
        self.assertFalse(collect_declaration_witnesses(record(['>=0.8.4', '<0.8.5']), CODES))
        self.assertFalse(collect_declaration_witnesses(record(['^0.8.0'], kind='library'), CODES))
        self.assertFalse(collect_declaration_witnesses(record(['0.8.1 || 0.8.4']), set()))
        self.assertEqual(len(collect_declaration_witnesses(record(['0.8.1 || 0.8.4']), CODES)), 1)

    def test_advisory_for_exact_selected_version_requires_grounded_receipt(self):
        raw = record(['0.8.4'])
        slither(raw, 'Version constraint 0.8.4 contains known severe issues (https://example.org/bugs)\n'
                     '\t- CompilerIssue\nIt is used by:\n\t- 0.8.4 (Main.sol#2)\n', anchored=True)
        witness, = collect_declaration_witnesses(raw, CODES)
        self.assertEqual(witness['category'], 'SWC-102')
        self.assertIn('0.8.4', witness['observation'])
        for modified in ('snapshot','run','location','source'):
            clone = copy.deepcopy(raw)
            if modified == 'snapshot': clone['evidence'][0]['snapshot_id'] = 'stale'
            if modified == 'run': clone['tool_runs'][0]['finding_audit'] = []
            if modified == 'location': clone['evidence'][0]['source_byte_range']['start'] += 1
            if modified == 'source': clone['source'] += '\n// changed source'
            self.assertFalse(collect_declaration_witnesses(clone, CODES), modified)

    def test_outdated_selected_release_and_source_constraint_independent_of_floating(self):
        msg = 'solc-0.5.17 is an outdated solc version. Use a more recent version (at least 0.8.0), if possible.'
        raw = record(['^0.5.0'], '0.5.17')
        slither(raw, msg)
        self.assertEqual({w['category'] for w in collect_declaration_witnesses(raw, CODES)}, CODES)
        for expr,version in [('>=0.5.0','0.5.17'),('^0.5.0','0.5.16')]:
            raw = record([expr],version)
            slither(raw,msg)
            self.assertEqual({w['category'] for w in collect_declaration_witnesses(raw, CODES)}, {'SWC-103'})

    def test_outdated_source_quote_actually_imposes_the_ceiling(self):
        raw = record(['>=0.4.0', '<0.6.0'], '0.5.17')
        slither(raw, 'solc-0.5.17 is an outdated solc version. Use a more recent version '
                     '(at least 0.8.0), if possible.')
        witness, = collect_declaration_witnesses(raw, {'SWC-102'})
        self.assertEqual((witness['line'], witness['version_constraint']), (3, '<0.6.0'))

    def test_multiline_directive_records_the_full_compiler_expression(self):
        import tempfile
        from pathlib import Path
        from scripts.analysis.prepare_compiler_ast import prepare_record
        from tests.support.paths import PROJECT_ROOT

        home = PROJECT_ROOT / '.local-runtime/solcx'
        binary = home / 'solc-v0.4.26'
        if not binary.is_file():
            self.skipTest('native compiler unavailable')
        source = ('// Unicode 源代码\npragma solidity\n  >=0.4.24 /* version floor */ <0.5.0;\n'
                  'contract Foo { string s = "pragma solidity 0.4.26;"; }\n')
        with tempfile.TemporaryDirectory() as artifacts:
            raw = prepare_record({'source': source, 'filename':'Foo.sol'}, home,
                                 Path(artifacts) / 'compile', compiler=binary)
        witness, = collect_declaration_witnesses(raw, {'SWC-103'})
        self.assertEqual(witness['quote'], 'pragma solidity')
        self.assertEqual(witness['source_excerpt'], 'pragma solidity\n  >=0.4.24 /* version floor */ <0.5.0;')
        self.assertEqual(witness['line'], 2)

    def test_collects_every_proven_pragma_including_shared_lines(self):
        import tempfile
        from pathlib import Path
        from scripts.analysis.prepare_compiler_ast import prepare_record
        from tests.support.paths import PROJECT_ROOT

        home = PROJECT_ROOT / '.local-runtime/solcx'
        binary = home / 'solc-v0.4.26'
        if not binary.is_file():
            self.skipTest('native compiler unavailable')

        def compiled(directives):
            source = '// UTF-8 编译器\n' + directives + '\ncontract Example {}'
            with tempfile.TemporaryDirectory() as artifacts:
                return prepare_record({'source': source, 'filename': 'Main.sol'}, home,
                                      Path(artifacts) / 'compile', compiler=binary)

        raw = compiled('pragma solidity ^0.4.24; pragma solidity <0.5.0;\npragma solidity >=0.4.10;')
        slither(raw, 'solc-0.4.26 is an outdated solc version. Use a more recent version '
                     '(at least 0.8.0), if possible.')
        raw['evidence'].extend(copy.deepcopy(raw['evidence']))
        result = collect_declaration_witnesses(raw, CODES)
        spans = lambda category: [(w['line'], w['source_byte_range']['start']) for w in result
                                  if w['category'] == category]
        source = raw['source'].encode()
        first, second, third = (source.index(('pragma solidity ' + expr).encode())
                                for expr in ['^0.4.24', '<0.5.0', '>=0.4.10'])
        self.assertEqual(spans('SWC-103'), [(2, first), (2, second), (3, third)])
        self.assertEqual(spans('SWC-102'), [(2, first), (2, second)])

        pinned = compiled('pragma solidity 0.4.26; pragma solidity 0.4.26;')
        slither(pinned, 'Version constraint 0.4.26 contains known severe issues (https://example.org/bugs)\n'
                        '\t- CompilerIssue\nIt is used by:\n\t- 0.4.26 (Main.sol#2)\n', anchored=True)
        pin, = collect_declaration_witnesses(pinned, CODES)
        self.assertEqual(pin['source_byte_range'], pinned['evidence'][0]['source_byte_range'])
