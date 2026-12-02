"""Catch corpus leakage through old sources, wrappers, renames, and split groups."""
import importlib
import json
from pathlib import Path
import tempfile
import unittest


def module():
    try:
        return importlib.import_module('contract_evidence.data.public_corpus')
    except ModuleNotFoundError:
        raise AssertionError('Public corpus exclusion implementation is missing')


def vault(name='Vault'):
    return ('pragma solidity ^0.8.20; contract ' + name + ' { '
            'mapping(address => uint256) public balance; '
            'function deposit() external payable { balance[msg.sender] += msg.value; } '
            'function withdraw(uint256 amount) external { '
            'require(balance[msg.sender] >= amount, "not // a comment"); '
            'balance[msg.sender] -= amount; '
            '(bool ok,) = msg.sender.call{value: amount}(""); require(ok); } '
            'function transfer(address recipient, uint256 amount) external { '
            'require(recipient != address(0)); require(balance[msg.sender] >= amount); '
            'balance[msg.sender] -= amount; balance[recipient] += amount; } }')


def record(root, name, source, project='one', **extra):
    path = root / 'new' / (name + '.sol')
    path.parent.mkdir(exist_ok=True)
    path.write_text(source)
    return dict(id=name, source_path=str(path.relative_to(root)),
                repository_url='https://github.com/example/security-exercises',
                revision='a' * 40, repository_path=name + '.sol',
                project_id=project, **extra)


class PublicCorpusTests(unittest.TestCase):
    def test_inventory_includes_embedded_sources_and_research_but_excludes_new_and_dependencies(self):
        m = module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = {'ELSA-main/datasets/old.sol': vault(),
                       'research_assets/upstream/source.Sol': vault('Research'),
                       'work/current/input.json': json.dumps({'messages': [{'content': json.dumps({'source': '1: ' + vault('Message')})}]}),
                       'experiment_results/current/records.jsonl': json.dumps({'source': vault('Experiment'), 'truth': ['SWC-107']}),
                       'new/source.sol': vault('New'), '.venv-train/lib/source.sol': vault('Env'),
                       'datasets/external/node_modules/source.sol': vault('Dependency')}
            for name, text in sources.items():
                path = root / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_text(text)
            index = m.build_exclusion_index(root, root / 'index.sqlite', included_roots=[root], excluded_roots=[root / 'new'])
            self.assertEqual(index.summary()['source_occurrences'], 4)
            self.assertEqual(index.summary()['existing_family_coverage']['reentrancy']['source_occurrences'], 1)
            self.assertTrue(index.matches(vault('Message')))
            self.assertEqual(index.summary()['errors'], [])
            index.close()

    def test_comment_normalization_preserves_strings_and_token_boundaries(self):
        m = module()
        self.assertEqual(m.fingerprint(vault())['token_sha256'],
                         m.fingerprint('// header\n' + vault().replace('contract ', 'contract /* header */ '))['token_sha256'])
        self.assertNotEqual(m.fingerprint('contract A { string x = "a b"; }')['token_sha256'],
                            m.fingerprint('contract A { string x = "ab"; }')['token_sha256'])
        self.assertNotEqual(m.fingerprint('contract A { uint a; }')['token_sha256'],
                            m.fingerprint('contract A { uinta; }')['token_sha256'])

    def test_exact_normalized_and_renamed_copies_are_rejected(self):
        m = module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root / 'old.sol').write_text(vault())
            index = m.build_exclusion_index(root, root / 'index.sqlite', included_roots=[root], excluded_roots=[root / 'new'])
            rows = [record(root, 'exact', vault()), record(root, 'comment', '//different\n' + vault()),
                    record(root, 'rename', vault('NewVault').replace('balance', 'credits').replace('amount', 'quantity'))]
            accepted, rejected, summary = m.deduplicate_records(rows, root, index)
            self.assertEqual(accepted, [])
            self.assertEqual({r['reason'] for r in rejected}, {'existing_source_exact', 'existing_source_tokens', 'existing_source_identifiers'})
            self.assertEqual(summary['input_records'], 3)
            index.close()

    def test_near_clone_is_rejected_without_tainting_unrelated_sibling_project_file(self):
        m = module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root / 'old.sol').write_text(vault())
            index = m.build_exclusion_index(root, root / 'index.sqlite', included_roots=[root], excluded_roots=[root / 'new'])
            rows = [record(root, 'repair', vault().replace('require(ok);', 'assert(ok);')),
                    record(root, 'other', 'contract Epoch { function epoch() external view returns(uint) { return block.number / 1000; } }')]
            accepted, rejected, _ = m.deduplicate_records(rows, root, index)
            self.assertEqual([r['id'] for r in accepted], ['other'])
            self.assertEqual(rejected[0]['reason'], 'existing_source_near_clone')
            index.close()

    def test_shared_library_containment_does_not_reject_whole_program(self):
        m = module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root / 'old.sol').write_text(vault())
            index = m.build_exclusion_index(root, root / 'index.sqlite', included_roots=[root], excluded_roots=[root / 'new'])
            source = vault() + '\ncontract Ledger { ' + ''.join('function f%d() external pure returns(uint) { return %d; }' % (i, i) for i in range(30)) + ' }'
            self.assertEqual(index.matches(source), [])
            index.close()

    def test_variants_project_revisions_and_cross_project_clones_share_split_groups(self):
        m = module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            index = m.build_exclusion_index(root, root / 'index.sqlite', included_roots=[root], excluded_roots=[root / 'new'])
            rows = [record(root, 'base', vault()), record(root, 'repair', vault().replace('require(ok);', 'assert(ok);'), variant_of='base'),
                    record(root, 'clone', vault('Renamed'), project='two'),
                    record(root, 'sibling', 'contract Sibling { uint public count; }', project='one')]
            rows[-1]['revision'] = 'b' * 40
            accepted, rejected, _ = m.deduplicate_records(rows, root, index)
            self.assertEqual(rejected, [])
            self.assertEqual(len({r['split_group'] for r in accepted}), 1)
            again, _, _ = m.deduplicate_records(list(reversed(rows)), root, index)
            self.assertEqual({r['id']: r['split_group'] for r in accepted}, {r['id']: r['split_group'] for r in again})
            index.close()

    def test_pinned_provenance_hash_and_variant_links_fail_closed(self):
        m = module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            index = m.build_exclusion_index(root, root / 'index.sqlite', included_roots=[root], excluded_roots=[root / 'new'])
            row = record(root, 'one', vault())
            for changes in ({'revision': 'main'}, {'source_sha256': '0' * 64}, {'sha256': '0' * 64}, {'variant_of': 'missing'}):
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    m.deduplicate_records([{**row, **changes}], root, index)
            index.close()

    def test_all_local_reference_inventory_cannot_automatically_exclude_downloaded_sources(self):
        m = module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'elsa').mkdir(); (root / 'elsa' / 'paper.sol').write_text('contract Paper { uint x; }')
            (root / 'external').mkdir(); (root / 'external' / 'download.sol').write_text(vault())
            reference = m.build_exclusion_index(root, root / 'reference.sqlite', excluded_roots=[root / 'new'])
            rows = [record(root, 'download', vault())]
            self.assertEqual(reference.summary().get('scope_kind'), 'reference_inventory')
            with self.assertRaises(ValueError):
                m.deduplicate_records(rows, root, reference)
            reference.close()
            approved = m.build_exclusion_index(root, root / 'approved.sqlite', included_roots=[root / 'elsa'])
            accepted, rejected, _ = m.deduplicate_records(rows, root, approved)
            self.assertEqual([r['id'] for r in accepted], ['download'])
            self.assertEqual(rejected, [])
            approved.close()

    def test_underlying_project_identity_crosses_dataset_repository_boundaries(self):
        m = module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            index = m.build_exclusion_index(root, root / 'index.sqlite', included_roots=[root], excluded_roots=[root / 'new'])
            left = record(root, 'left', vault(), project='https://github.com/Project/Protocol.git')
            right = record(root, 'right', 'contract Different { bytes32 public value; }', project='report-43',
                           audited_repository_urls=['https://github.com/project/protocol'])
            right['repository_url'] = 'https://github.com/another/published-dataset'
            admitted, _, _ = m.deduplicate_records([left, right], root, index)
            self.assertEqual(len({r['project_group'] for r in admitted}), 1)
            self.assertEqual(len({r['split_group'] for r in admitted}), 1)
            index.close()

    def test_empty_or_comment_only_files_are_not_admitted_as_source_cases(self):
        m = module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            index = m.build_exclusion_index(root, root / 'index.sqlite', included_roots=[root], excluded_roots=[root / 'new'])
            rows = [record(root, 'empty', ''), record(root, 'comments', '// placeholder source\n')]
            accepted, rejected, _ = m.deduplicate_records(rows, root, index)
            self.assertEqual(accepted, [])
            self.assertEqual({r['reason'] for r in rejected}, {'invalid_source_no_tokens'})
            index.close()


if __name__ == '__main__':
    unittest.main()
