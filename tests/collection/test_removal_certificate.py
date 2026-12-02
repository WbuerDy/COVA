import copy
import unittest
from unittest.mock import patch

from contract_evidence.collection.removal_certificate import collect_certificates
from contract_evidence.collection.no_effect_declaration_review import _Build, collect_unused_witnesses
from tests.collection.test_no_effect_declaration_review import SRC, compiled


class RemovalCertificateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = compiled(SRC)

    def test_certifies_actual_removal_and_preserves_previous_site_coordinates(self):
        first = collect_certificates(self.raw, ['SWC-135'])
        self.assertEqual(first, collect_certificates(self.raw, ['SWC-135']))
        self.assertEqual([w['line'] for w in first], [4,6])
        native = {w['line']:w for w in collect_unused_witnesses(self.raw, ['SWC-135'])}
        for w in first:
            self.assertEqual(w['source_byte_range'],native[w['line']]['source_byte_range'])
            span=w['removal_byte_range']
            self.assertEqual(SRC.encode()[span['start']:span['start']+span['length']].decode(), w['removal_excerpt'])
            self.assertEqual(w['original_surface_sha256'],w['variant_surface_sha256'])
            self.assertNotEqual(w['original_input_sha256'],w['variant_input_sha256'])
            for key in ('compiler_sha256','original_output_sha256','variant_output_sha256'):
                self.assertRegex(w[key],r'^[0-9a-f]{64}$')
            self.assertEqual(w['effective_settings']['metadata']['bytecodeHash'],'none')

    def test_failed_recompile_or_change_in_even_another_contract_blocks_certificate(self):
        raw = compiled(SRC+'\ncontract Other { function f() external {} }')
        compiler = _Build.compile
        def changed(build,settings,file=None,erase=None):
            result = compiler(build,settings,file,erase)
            if erase:
                result['contracts']['T.sol']['Other']['evm']['deployedBytecode']['object'] += '00'
            return result
        with patch.object(_Build,'compile',changed):
            self.assertEqual(collect_certificates(raw, ['SWC-135']), [])
        with patch.object(_Build,'compile',return_value=None):
            self.assertEqual(collect_certificates(raw, ['SWC-135']), [])

    def test_references_stale_snapshot_and_unrequested_scope_do_not_certify(self):
        raw = compiled(SRC.replace('return active();', 'return hidden()+discard+active();'))
        self.assertEqual(collect_certificates(raw, ['SWC-135']), [])
        stale = copy.deepcopy(self.raw)
        stale['source'] += ' '
        self.assertEqual(collect_certificates(stale, ['SWC-135']), [])
        self.assertEqual(collect_certificates(self.raw, ['SWC-111']), [])
