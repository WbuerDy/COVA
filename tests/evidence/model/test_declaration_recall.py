import copy
from pathlib import Path
import tempfile
import unittest

from contract_evidence.collection.candidates import _source_files
from contract_evidence.collection.compiler_diagnostic_witnesses import collect_compiler_witnesses
from contract_evidence.collection.declaration_witnesses import collect_declaration_witnesses
from contract_evidence.compiler.compiler_ast import seal
from contract_evidence.evidence.model import diagnostic_publication as publication
from contract_evidence.learning.small_model_schema import strip_comments
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.collection.test_declaration_witnesses import record, slither
from tests.support.paths import PROJECT_ROOT


def inputs(raw, scope):
    raw['id'] = 'item'
    name, files = _source_files(raw)
    source = files[name]
    snapshot = source['snapshot_id']
    version = raw['compiler_ast']['provenance']['compiler']['version']
    material = dict(sources=[dict(file='F1', offset=0, snapshot=snapshot, compiler=version,
        lines={str(i): l for i, l in enumerate(strip_comments(source['source']).split('\n'), 1) if l.strip()})])
    native = collect_declaration_witnesses(raw, scope)
    if set(scope).intersection({'SWC-100', 'SWC-108'}):
        native += collect_compiler_witnesses(raw, scope)
    sites = publication.assemble(raw, material, native, [])
    report = dict(id='item', snapshots=[snapshot], findings={}, retained=[], pending={}, unconfirmed=[])
    candidate, report = publication.publish(dict(id='item', categories=[]), report, sites, {})
    audit = dict(sites=sites, confirmed={k:[dict(site_id=s['site_id'], quote=s['native'][0].get('source_excerpt',
        s['display_quote'][s['column_start']:s['column_end']].strip()), reason='The targeted reviewer confirmed this exact declaration.') for s in v]
        for k, v in sites.items()})
    return raw, material, candidate, report, audit, scope


class DeclarationRecallTests(unittest.TestCase):
    def review(self, *args):
        from contract_evidence.evidence.model.declaration_recall import review
        return review(*args)

    def test_anchored_floating_advisory_expands_triage_only(self):
        raw = record(['^0.8.0'])
        slither(raw, 'Version constraint ^0.8.0 contains known severe issues (policy)\n'
                     '\t- CompilerIssue\nIt is used by:\n\t- ^0.8.0 (Main.sol#2)', anchored=True)
        r, m, c, p, a, s = inputs(raw, ['SWC-102'])
        candidate, report, audit = self.review(r, m, c, p, a, s)
        self.assertEqual([x['family'] for x in candidate['categories']], ['SWC-102'])
        self.assertEqual(report['retained'], [])
        self.assertEqual(report['unconfirmed'], ['SWC-102'])
        site, = audit['sites']['SWC-102']
        self.assertEqual(site['native'][0]['basis'], 'slither.solc-version.constraint-advisory')
        self.assertEqual(site['native'][0]['advisory'], 'CompilerIssue')
        self.assertEqual(self.review(r, m, candidate, report, audit, s), (candidate, report, audit))
        wrong = copy.deepcopy(r)
        wrong['evidence'][0]['source_byte_range']['start'] += 1
        self.assertEqual(self.review(wrong, m, c, p, a, s), (c, p, a))

    def test_grounded_selected_compiler_and_same_site_review_support_bounded_claim(self):
        raw = record(['^0.5.0'], version='0.5.17')
        slither(raw, 'solc-0.5.17 is an outdated solc version. Use a more recent version '
                     '(at least 0.8.0), if possible.')
        r, m, c, p, a, s = inputs(raw, ['SWC-102'])
        before = copy.deepcopy((c, p, a))
        candidate, report, audit = self.review(r, m, c, p, a, s)
        self.assertEqual(report['retained'], ['SWC-102'])
        self.assertIn('0.5.17', report['findings']['SWC-102']['citations'][0]['claim'])
        self.assertEqual(before, (c, p, a))
        self.assertEqual(self.review(r, m, candidate, report, audit, s), (candidate, report, audit))
        a['confirmed']['SWC-102'][0]['quote'] = 'different operation'
        self.assertEqual(self.review(r, m, c, p, a, s)[1]['retained'], [])

    def test_changed_prior_build_cannot_acquire_a_confirmation_during_replay(self):
        raw = record(['^0.5.0'], version='0.5.17')
        slither(raw, 'solc-0.5.17 is an outdated solc version. Use a more recent version '
                     '(at least 0.8.0), if possible.')
        r, m, c, p, a, s = inputs(raw, ['SWC-102'])
        a['sites']['SWC-102'][0]['native'][0]['compilation_id'] = 'different-build'
        first = self.review(r, m, c, p, a, s)
        self.assertEqual(first[1]['retained'], [])
        self.assertEqual(self.review(r, m, *first, s), first)

    def test_archived_confirmed_native_site_requires_its_original_candidate(self):
        raw = record(['^0.5.0'], version='0.5.17')
        slither(raw, 'solc-0.5.17 is an outdated solc version. Use a more recent version '
                     '(at least 0.8.0), if possible.')
        r, m, c, p, a, s = inputs(raw, ['SWC-102'])
        c['categories'][0]['entry_ids'].clear()
        with self.assertRaises(ValueError):
            self.review(r, m, c, p, a, s)

    def test_explicit_equals_is_a_pin_and_requires_fresh_review_at_a_new_site(self):
        raw = record(['=0.8.4'])
        slither(raw, 'Version constraint =0.8.4 contains known severe issues (policy)\n'
                     '\t- CompilerIssue\nIt is used by:\n\t- =0.8.4 (Main.sol#2)', anchored=True)
        _, report, audit = self.review(*inputs(raw, ['SWC-102']))
        self.assertEqual(report['unconfirmed'], ['SWC-102'])
        self.assertEqual(report['retained'], [])
        witness, = audit['sites']['SWC-102'][0]['native']
        self.assertEqual(witness['basis'], 'slither.solc-version.known-issues')
        self.assertIn('pins the selected compiler 0.8.4', witness['observation'])

    def test_default_public_warning_and_default_internal_state_have_different_support(self):
        binaries = PROJECT_ROOT / '.local-runtime/solcx'
        compiler = binaries / 'solc-v0.4.26'
        if not compiler.exists():
            self.skipTest('pinned solc unavailable')
        source = ('pragma solidity 0.4.26;\ncontract Example {\n uint balance;\n'
                  ' function check() pure returns (uint) { return 1; }\n}\n')
        with tempfile.TemporaryDirectory() as tmp:
            raw = prepare_record(dict(filename='Main.sol', source=source), binaries, Path(tmp)/'compile', compiler=compiler)
        args = inputs(raw, ['SWC-100', 'SWC-108'])
        candidate, report, audit = self.review(*args)
        self.assertEqual(report['retained'], ['SWC-100'])
        self.assertEqual(report['unconfirmed'], ['SWC-108'])
        self.assertEqual(set(x['family'] for x in candidate['categories']), {'SWC-100', 'SWC-108'})
        proof, = report['findings']['SWC-100']['admissible_witnesses']
        self.assertTrue(proof['witness']['compiler_warning']['message'].startswith('No visibility specified'))

    def test_scope_and_sources_cannot_be_substituted(self):
        raw = record(['0.8.4'])
        args = inputs(raw, ['SWC-102'])
        r, m, c, p, a, s = args
        self.assertEqual(self.review(r, m, c, p, a, ['SWC-103']), (c, p, a))
        p['snapshots'] = ['different']
        with self.assertRaises(ValueError):
            self.review(*args)

    def test_public_abi_certificate_excludes_intended_inherited_selectors_and_explicit_public(self):
        binaries = PROJECT_ROOT / '.local-runtime/solcx'
        compiler = binaries / 'solc-v0.4.26'
        if not compiler.exists():
            self.skipTest('pinned solc unavailable')
        source = ('pragma solidity 0.4.26;\ninterface I { function foo(uint n) external; }\n'
                  'contract Impl is I {\n constructor() public {}\n function foo(uint n) {}\n'
                  ' function explicitPublic() public {}\n function onlyHere(address who) {}\n}\n')
        with tempfile.TemporaryDirectory() as tmp:
            raw = prepare_record(dict(filename='Main.sol', source=source), binaries, Path(tmp)/'compile', compiler=compiler)
        r, m, c, p, a, s = inputs(raw, ['SWC-100'])
        a['confirmed'] = {}
        self.assertEqual(raw['compiler_ast']['status'], 'ok')
        nc, nr, na = self.review(r, m, c, p, a, s)
        self.assertEqual(nr['retained'], ['SWC-100'])
        finding = nr['findings']['SWC-100']
        self.assertEqual([q['local_line'] for q in finding['citations']], [7])
        witness, = finding['admissible_witnesses']
        self.assertEqual(witness['witness']['abi_certificate']['signature'], 'onlyHere(address)')
        self.assertNotIn('confirmation', witness['witness'])
        self.assertEqual(self.review(r, m, nc, nr, na, s), (nc, nr, na))
        mismatched = copy.deepcopy(r)
        for d in mismatched['compiler_ast']['diagnostics']:
            if d['message'].startswith('No visibility specified'):
                d['sourceLocation']['end'] -= 1
        mismatched['compiler_ast'] = seal(mismatched['compiler_ast'])
        self.assertEqual(self.review(mismatched, m, c, p, a, s)[1]['retained'], [])
