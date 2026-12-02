"""Verify when an intermediate condition cannot change the selected private call."""
from itertools import product

from contract_evidence.source.source_index import _ast_walk
from .no_effect_declaration_review import _verified
from .redundant_condition_recall import _dispatch, _term, _value


def _chain(build, path, root):
    predicates, atoms = [], {}
    branch = root
    source = build.sources[path]
    while branch and branch.get('nodeType') == 'IfStatement':
        condition = branch['condition']
        term = _term(condition, build, atoms)
        if not term or len(atoms) > 8 or len(predicates) == 32 or not source.span(condition):
            return
        predicates.append((condition, term, branch['trueBody']))
        branch = branch.get('falseBody')

    fallback = _dispatch(branch, build) if branch else None
    if not fallback or not atoms or len(predicates) < 2:
        return
    possible = list(product((False, True), repeat=len(atoms)))
    for i, (condition, term, body) in enumerate(predicates[:-1]):
        matched = [row for row in possible if _value(term, row)]
        possible = [row for row in possible if not _value(term, row)]
        if not possible:
            return
        if not matched:
            continue
        call = _dispatch(body, build)
        if not call or call[:2] != fallback[:2]:
            continue
        following = predicates[i + 1:]
        if any(_value(later, row) for _, later, _ in following for row in matched):
            continue
        yield build.witness(path, condition, 'solc:redundant_intermediate_dispatch',
            'Every assignment reaching this handler would select the final fallback if this arm were omitted. '
            'All intervening predicates are stable Boolean reads. Both calls resolve to the same private '
            'function with the same scalar arguments.',
            callee_ast_id=call[0], arm_statement_ast_id=call[2], fallback_statement_ast_id=fallback[2],
            preceding_condition_ids=[c['id'] for c, _, _ in predicates[:i]],
            following_condition_ids=[c['id'] for c, _, _ in following],
            atom_count=len(atoms), satisfying_remaining_assignments=len(matched))


def collect(raw, scope):
    build = _verified(raw, scope)
    if not build:
        return []
    result = []
    for path, tree in build.trees.items():
        chain_nodes = [n for n, _ in _ast_walk(tree) if n.get('nodeType') == 'IfStatement']
        tails = {n['falseBody']['id'] for n in chain_nodes if n.get('falseBody')}
        for root in chain_nodes:
            if root['id'] not in tails:
                result.extend(_chain(build, path, root))
    return result
