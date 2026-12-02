"""Reproductions of the failed run's schema/parser and citation mismatches."""
import importlib.util
import json
import unittest

CANDIDATES = [dict(id='A', category='SWC-107', record_ids=['risk-a']),
              dict(id='B', category='SWC-104', record_ids=['risk-b'])]
ALLOWED = {'A': ['risk-a', 'code-a'], 'B': ['risk-b', 'code-b']}
LABELS = {'SWC-107': 'Reentrancy', 'SWC-104': 'Unchecked return', 'no_target': 'No target found'}


class AdjudicationTests(unittest.TestCase):
    def test_final_parser_enforces_one_principal_location(self):
        from contract_evidence.runtime.adjudication import parse_final
        candidates = [dict(c, category='SWC-107') for c in CANDIDATES]
        checks = [dict(candidate_id=c['id'], verdict='supported') for c in candidates]
        with self.assertRaises(ValueError):
            parse_final(json.dumps(dict(label='SWC-107', evidence=['code-a', 'code-b'], location=['A', 'B'])),
                        LABELS, candidates, checks, ALLOWED)

    def test_supported_finding_survives_an_unrelated_unknown(self):
        from contract_evidence.runtime.adjudication import parse_final
        checks = [dict(candidate_id='A', verdict='supported', evidence=['code-a']),
                  dict(candidate_id='B', verdict='insufficient', evidence=[])]
        prediction = dict(label='SWC-107', evidence=['code-a'], location=['A'])
        self.assertEqual(parse_final(json.dumps(prediction), LABELS, CANDIDATES, checks, ALLOWED), prediction)
        for invalid in (dict(label='no_target', evidence=[], location=[]),
                        dict(label='SWC-104', evidence=['code-b'], location=['B'])):
            with self.assertRaises(ValueError):
                parse_final(json.dumps(invalid), LABELS, CANDIDATES, checks, ALLOWED)

    def test_refuted_and_unknown_cannot_be_declared_no_target(self):
        from contract_evidence.runtime.adjudication import parse_final
        checks = [dict(candidate_id='A', verdict='refuted'), dict(candidate_id='B', verdict='insufficient')]
        with self.assertRaises(ValueError):
            parse_final(json.dumps(dict(label='no_target', evidence=[], location=[])),
                        LABELS, CANDIDATES, checks, ALLOWED)

    @unittest.skipUnless(importlib.util.find_spec('jsonschema'), 'optional JSON-schema dependency')
    def test_classification_schema_binds_supported_label_location_and_evidence(self):
        import jsonschema
        from contract_evidence.runtime.adjudication import response_format, parse_final
        checks = [dict(candidate_id='A', verdict='supported', evidence=['code-a']),
                  dict(candidate_id='B', verdict='supported', evidence=['code-b'])]
        schema = response_format('classify', CANDIDATES, ALLOWED, labels=LABELS,
                                 checks=checks)['json_schema']['schema']
        for label, cid, ref in [('SWC-107', 'A', 'code-a'), ('SWC-104', 'B', 'code-b')]:
            valid = dict(label=label, location=[cid], evidence=[ref])
            jsonschema.validate(valid, schema)
            self.assertEqual(parse_final(json.dumps(valid), LABELS, CANDIDATES, checks, ALLOWED), valid)
        for invalid in (dict(label='SWC-107', location=[], evidence=[]),
                        dict(label='SWC-107', location=['A'], evidence=[]),
                        dict(label='SWC-107', location=['B'], evidence=['code-b']),
                        dict(label='SWC-107', location=['A'], evidence=['code-b']),
                        dict(label='SWC-107', location=['A', 'B'], evidence=['code-a', 'code-b']),
                        dict(label='no_target', location=[], evidence=[])):
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(invalid, schema)

    @unittest.skipUnless(importlib.util.find_spec('jsonschema'), 'optional JSON-schema dependency')
    def test_classification_schema_excludes_unknown_and_refuted_candidates(self):
        import jsonschema
        from contract_evidence.runtime.adjudication import response_format
        checks = [dict(candidate_id='A', verdict='supported'), dict(candidate_id='B', verdict='insufficient')]
        for verdict in ('insufficient', 'refuted'):
            checks[1]['verdict'] = verdict
            schema = response_format('classify', CANDIDATES, ALLOWED, labels=LABELS,
                                     checks=checks)['json_schema']['schema']
            jsonschema.validate(dict(label='SWC-107', location=['A'], evidence=['code-a']), schema)
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(dict(label='SWC-104', location=['B'], evidence=['code-b']), schema)
        checks[0]['verdict'] = 'refuted'
        schema = response_format('classify', CANDIDATES, ALLOWED, labels=LABELS,
                                 checks=checks)['json_schema']['schema']
        jsonschema.validate(dict(label='no_target', location=[], evidence=[]), schema)
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(dict(label='SWC-107', location=['A'], evidence=['code-a']), schema)

    def test_candidate_map_normalizes_to_auditable_check_records(self):
        from contract_evidence.runtime.adjudication import parse_checks
        value = dict(checks={'A': dict(evidence=['code-a'], reason='Call before debit', verdict='supported'),
                             'B': dict(evidence=['code-b'], reason='Return checked and failure reverts', verdict='refuted')}, requests=[])
        checks = parse_checks(json.dumps(value), CANDIDATES, ALLOWED, [])['checks']
        self.assertEqual([(c['candidate_id'], c['verdict']) for c in checks], [('A', 'supported'), ('B', 'refuted')])

    def test_invalid_sibling_preserves_valid_check_for_targeted_repair(self):
        from contract_evidence.runtime.adjudication import parse_checks, CheckValidationError
        value = dict(checks={'A': dict(evidence=['code-a'], reason='Call before debit', verdict='supported'),
                             'B': dict(evidence=[], reason='No evidence', verdict='refuted')}, requests=[])
        with self.assertRaises(CheckValidationError) as caught:
            parse_checks(json.dumps(value), CANDIDATES, ALLOWED, [])
        self.assertEqual(caught.exception.valid_checks[0]['candidate_id'], 'A')
        self.assertEqual(caught.exception.invalid_ids, ['B'])

    def test_selected_label_cannot_cite_another_supported_category(self):
        from contract_evidence.runtime.adjudication import parse_final
        checks = [dict(candidate_id='A', verdict='supported', evidence=['code-a'], reason='call before debit'),
                  dict(candidate_id='B', verdict='supported', evidence=['code-b'], reason='unchecked return')]
        for prediction in (dict(label='SWC-107', evidence=['risk-b'], location=['B']),
                           dict(label='SWC-107', evidence=['risk-b'], location=['A']),
                           dict(label='SWC-107', evidence=[], location=[])):
            with self.assertRaises(ValueError):
                parse_final(json.dumps(prediction), LABELS, CANDIDATES, checks, ALLOWED)

    def test_invalid_sibling_preserves_valid_expansion_requests(self):
        from contract_evidence.runtime.adjudication import parse_checks, CheckValidationError
        value = dict(checks={'A': dict(evidence=['code-a'], reason='Need helper implementation', verdict='insufficient'),
                             'B': dict(evidence=[], reason='No evidence', verdict='refuted')}, requests=['helper-a'])
        with self.assertRaises(CheckValidationError) as caught:
            parse_checks(json.dumps(value), CANDIDATES, ALLOWED, ['helper-a'])
        self.assertEqual(caught.exception.requests, ['helper-a'])

    def test_duplicate_citations_and_requests_are_losslessly_normalized(self):
        from contract_evidence.runtime.adjudication import parse_checks
        value = dict(checks={'A': dict(evidence=['code-a', 'code-a'], reason='Need helper body', verdict='insufficient')},
                     requests=['helper-a', 'helper-a'])
        parsed = parse_checks(json.dumps(value), CANDIDATES[:1], ALLOWED, ['helper-a'])
        self.assertEqual(parsed['checks'][0]['evidence'], ['code-a'])
        self.assertEqual(parsed['requests'], ['helper-a'])

    def test_no_target_does_not_override_supported_or_insufficient_checks(self):
        from contract_evidence.runtime.adjudication import parse_final
        text = json.dumps(dict(label='no_target', evidence=[], location=[]))
        for verdict in ('supported', 'insufficient'):
            with self.assertRaises(ValueError):
                parse_final(text, LABELS, CANDIDATES[:1], [dict(candidate_id='A', verdict=verdict)], ALLOWED)

    @unittest.skipUnless(importlib.util.find_spec('jsonschema'), 'JSON-schema validation optional dependency')
    def test_decoding_schema_rejects_recorded_foreign_and_empty_citations(self):
        import jsonschema
        from contract_evidence.runtime.adjudication import response_format
        schema = response_format('verify', CANDIDATES, ALLOWED)['json_schema']['schema']
        value = dict(checks={'A': dict(evidence=['risk-a'], reason='Risk is present', verdict='supported'),
                             'B': dict(evidence=['risk-b'], reason='Return checked', verdict='refuted')}, requests=[])
        jsonschema.validate(value, schema)
        for refs in ([], ['risk-a']):
            value['checks']['B']['evidence'] = refs
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(value, schema)
        value['checks']['B'].update(evidence=[], verdict='insufficient')
        jsonschema.validate(value, schema)


if __name__ == '__main__':
    unittest.main()
