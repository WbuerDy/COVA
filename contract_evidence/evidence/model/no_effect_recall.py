"""Certify a discarded scalar computation repeated unconditionally in the next statement."""
from bisect import bisect_right
from copy import deepcopy
import re

from contract_evidence.collection.no_effect_declaration_review import _verified
from contract_evidence.source.source_index import _ast_walk
from . import unused_result_candidates as discarded


_SCALAR = re.compile(r't_(?:address(?:_payable)?|u?int\d+|bytes\d+|bool)')
_LOCAL_NODES = {'Block', 'UncheckedBlock', 'VariableDeclarationStatement', 'VariableDeclaration',
                'ExpressionStatement', 'Return', 'Identifier', 'Literal', 'TupleExpression',
                'BinaryOperation', 'UnaryOperation', 'Conditional', 'ElementaryTypeName',
                'ElementaryTypeNameExpression', 'Assignment', 'MemberAccess', 'FunctionCall'}
_BUILTINS = {'require', 'assert', 'keccak256', 'sha256', 'addmod', 'mulmod'}


def _type(n):
    return n.get('typeDescriptions', {}).get('typeIdentifier', '')


def _closure(build, declarations, fid, seen):
    """Acyclic scalar-only code with local operations and deterministic builtins."""
    if fid in seen or fid not in declarations:
        return None
    fn = build.nodes[fid]
    if fn.get('modifiers') or any(not _SCALAR.fullmatch(_type(p))
            for field in ('parameters', 'returnParameters') for p in fn[field]['parameters']):
        return None
    body = [n for n, _ in _ast_walk(fn['body'])]
    locals_ = {n['id'] for n, _ in _ast_walk(fn) if n.get('nodeType') == 'VariableDeclaration'
               and _SCALAR.fullmatch(_type(n)) and not n.get('stateVariable')}
    closure = {fid}
    for n in body:
        kind = n.get('nodeType')
        if kind not in _LOCAL_NODES or n.get('function') or kind == 'VariableDeclaration' and n['id'] not in locals_:
            return None
        if kind == 'MemberAccess':
            base = n['expression']
            if (n.get('memberName') not in ('encode', 'encodePacked') or base.get('nodeType') != 'Identifier'
                    or base.get('name') != 'abi' or _type(base) != 't_magic_abi'):
                return None
        if kind == 'Identifier':
            ref = n.get('referencedDeclaration')
            if ref in locals_:
                continue
            if ref in declarations:
                nested = _closure(build, declarations, ref, seen | {fid})
                if nested is None:
                    return None
                closure.update(nested)
            elif not (type(ref) is int and ref < 0 and (n.get('name') in _BUILTINS or
                      (n.get('name') == 'abi' and _type(n) == 't_magic_abi'))):
                return None
        if kind == 'FunctionCall':
            if (n.get('kind') not in ('functionCall', 'typeConversion') or
                    n.get('kind') == 'functionCall' and n['expression']['nodeType'] not in ('Identifier', 'MemberAccess')):
                return None
    return closure


def _arguments(build, call):
    if call.get('nodeType') != 'FunctionCall' or call.get('names'):
        return None
    args = []
    for n in call['arguments']:
        ref = n.get('referencedDeclaration')
        decl = build.nodes.get(ref, {})
        if (n['nodeType'] != 'Identifier' or decl.get('nodeType') != 'VariableDeclaration'
                or decl.get('stateVariable') or not _SCALAR.fullmatch(_type(n))):
            return None
        args.append(ref)
    return tuple(args)


def _consumed(build, stmt, fid, args):
    if stmt['nodeType'] == 'Return':
        e = stmt.get('expression') or {}
    elif stmt['nodeType'] == 'VariableDeclarationStatement':
        e = stmt.get('initialValue') or {}
    else:
        return None
    # Follow only mandatory expression evaluation. A cast or a receiver with
    # zero arguments cannot evaluate another effect before obtaining its input.
    while e.get('nodeType') == 'FunctionCall' and not e.get('names'):
        callee = e['expression']
        if (callee.get('nodeType') == 'Identifier' and callee.get('referencedDeclaration') == fid
                and _arguments(build, e) == args):
            return e
        if e.get('kind') == 'typeConversion' and len(e['arguments']) == 1:
            e = e['arguments'][0]
        elif not e['arguments'] and callee.get('nodeType') == 'MemberAccess':
            e = callee['expression']
        else:
            return None
    return None


def _proofs(build):
    witnesses = {w['ast_id']: w for w in discarded._witnesses(build)}
    if not witnesses or build.version < (0, 6, 0):
        return
    declarations = discarded._callees(build)
    for path, contract in build.contracts:
        source = build.sources[path]
        for block, _ in _ast_walk(contract):
            if block.get('nodeType') not in ('Block', 'UncheckedBlock'):
                continue
            statements = block.get('statements', [])
            for first, after in zip(statements, statements[1:]):
                w = witnesses.get(first['id'])
                if not w:
                    continue
                fid = w['callee_ast_id']
                args = _arguments(build, first['expression'])
                repeat = _consumed(build, after, fid, args) if args is not None else None
                if not repeat:
                    continue
                closure = _closure(build, declarations, fid, set())
                span = source.span(repeat)
                if not closure or not span:
                    continue
                n = bisect_right(source.starts, span[0])
                proof = dict(compilation_id=build.id, callee_ast_id=fid, checked_function_ast_ids=sorted(closure),
                             argument_declaration_ids=list(args), discarded=w,
                             consumed=dict(file=path, snapshot_id=build.files[path]['snapshot_id'], line=n,
                                 ast_id=repeat['id'], quote=source.lines[n-1], expression=source.data[slice(*span)].decode(),
                                 source_byte_range=dict(start=span[0], length=span[1]-span[0])))
                yield proof


def review_report(raw, material, candidate, report, scope):
    category = discarded.CATEGORY
    if category not in scope:
        return candidate, report
    if (raw.get('id') != candidate.get('id') or report.get('id') != candidate.get('id')
            or report['snapshots'] != [u['snapshot'] for u in material['sources']]):
        raise ValueError('Different source or report identities in discarded result review')
    build = _verified(raw, scope)
    if not build:
        return candidate, report
    proofs = list(_proofs(build))
    if not proofs:
        return candidate, report
    candidate, ledger = discarded.expand(raw, material, candidate, {}, scope)
    sites = ledger['sites'][category]
    updated = deepcopy(report)
    finding = updated['findings'].setdefault(category, dict(basis='redundant_internal_pure_result',
                               views=['compiler_ast'], citations=[], admissible_witnesses=[]))
    for proof in proofs:
        site, = [s for s in sites if proof['discarded'] in s['native']]
        witness = dict(origin='repeated_deterministic_computation', witness=dict(site_id=site['site_id'], **proof))
        if witness in finding['admissible_witnesses']:
            continue
        finding['admissible_witnesses'].append(witness)
        finding['citations'].append(dict(file=site['file'], line=site['line'], local_line=site['local_line'],
            snapshot=site['snapshot'], quote=site['quote'], origin='repeated_deterministic_computation',
            claim='The statement discards a pure result. The next statement necessarily computes it again '
                  'with the same scalar arguments and uses the result.'))
    if category not in updated['retained']:
        updated['retained'].append(category)
    updated['unconfirmed'] = [f for f in updated['unconfirmed'] if f != category]
    updated.get('pending', {}).pop(category, None)
    return candidate, updated
