"""A bare return has no expression and cannot establish a rejecting guard."""
import unittest

from contract_evidence.collection.entry_review import _condition
from contract_evidence.source.evidence_slices import _builtin


class NullableGuardExpressionTests(unittest.TestCase):
    def test_old_solc_explicit_null_bare_return_is_not_a_builtin_or_guard(self):
        bare_return = {'nodeType': 'Return', 'expression': None}
        self.assertFalse(_builtin(None, {'revert'}))
        self.assertIsNone(_condition(bare_return))
        for branch in (bare_return, {'nodeType': 'Block', 'statements': [bare_return]}):
            with self.subTest(branch=branch['nodeType']):
                self.assertIsNone(_condition({'nodeType': 'IfStatement', 'condition': {'nodeType': 'Identifier'},
                                              'trueBody': branch, 'falseBody': None}))

    def test_real_builtin_remains_guard_and_same_spelling_local_function_does_not(self):
        condition = {'nodeType': 'Identifier', 'name': 'ok', 'referencedDeclaration': 5}
        def guard(ref):
            return {'nodeType': 'ExpressionStatement', 'expression': {'nodeType': 'FunctionCall',
                    'expression': {'nodeType': 'Identifier', 'name': 'require', 'referencedDeclaration': ref},
                    'arguments': [condition]}}
        self.assertIs(_condition(guard(-18)), condition)
        self.assertIsNone(_condition(guard(18)))


if __name__ == '__main__':
    unittest.main()
