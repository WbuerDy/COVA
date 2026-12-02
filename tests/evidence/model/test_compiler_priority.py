import copy
import unittest


class CompilerPriorityTests(unittest.TestCase):
    def test_comments_names_string_literals_and_whitespace_are_invisible_to_features(self):
        from contract_evidence.evidence.model.compiler_priority import feature_vector
        a = 'pragma solidity ^0.7.2; contract Fish { string s = "SWC-103"; function run() public {} }'
        b = '/* SWC-108 */ pragma solidity ^0.7.2;\ncontract B {string note="unrelated";function foo() public{}}'
        self.assertEqual(feature_vector(a), feature_vector(b))
        self.assertNotEqual(feature_vector(a), feature_vector(a.replace('^0.7.2', '0.7.2')))

    def test_nonvalidated_model_is_an_exact_passthrough(self):
        from contract_evidence.evidence.model.compiler_priority import prioritize
        report = dict(id='x', retained=['SWC-103'], findings={'SWC-103': {'citations': [{'line': 2}]}})
        self.assertEqual(prioritize({'source': 'pragma solidity ^0.8.0;'}, report, {'models': {}}), report)

    def test_demoted_finding_preserves_original_and_does_not_mutate_report(self):
        from contract_evidence.evidence.model.compiler_priority import FEATURES, prioritize
        report = dict(id='x', retained=['SWC-103', 'other'], findings={'SWC-103': {'citations': [{'line': 1}]}, 'other': {}})
        prior = copy.deepcopy(report)
        n = len(FEATURES)
        model = dict(accepted=True, intercept=-2., weights=[0.]*n, mean=[0.]*n, scale=[1.]*n, threshold=.5)
        source = {'source': 'pragma solidity ^0.5.0; contract A {}'}
        out = prioritize(source, report, dict(features=list(FEATURES), models={'SWC-103': model}))
        self.assertEqual(out['retained'], ['other'])
        self.assertEqual(out['unconfirmed'], ['SWC-103'])
        self.assertEqual(out['secondary_findings']['SWC-103'], prior['findings']['SWC-103'])
        self.assertEqual(report, prior)
        self.assertEqual(prioritize(source, out, dict(features=list(FEATURES), models={'SWC-103': model})), out)


class PriorityContaminationTests(unittest.TestCase):
    def test_detects_exact_containment_and_edited_or_renamed_code(self):
        from scripts.experiments.compiler_priority_training import signatures, overlaps
        src = 'contract Holding { ' + ' '.join(f'function get{i}(uint x) public returns(uint) {{ return x * {i} + {i+1}; }}' for i in range(25)) + '}'
        safe = 'contract EntirelyDifferent { function work() external {} }'
        keys = signatures(src)
        self.assertTrue(overlaps(keys, signatures('// header\n' + src)))
        self.assertTrue(overlaps(keys, signatures(safe + src.replace('Holding', 'Other').replace('get', 'retrieve'))))
        self.assertFalse(overlaps(keys, signatures(safe)))
