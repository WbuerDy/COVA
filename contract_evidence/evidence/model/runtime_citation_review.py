"""Annotate pending arithmetic reviews with compiler facts about their cited statements."""
from bisect import bisect_right
from copy import deepcopy
import re

from contract_evidence.collection.candidates import _source_files
from contract_evidence.compiler.compiler_ast import SCHEMA, validate_artifact
from contract_evidence.source.source_index import _ast_walk
from .differential_review import has_status_assertion


def eligible(report):
    """Select only a location-unconfirmed arithmetic witness with coincident endpoints."""
    pending = report.get('pending', {}).get('arithmetic', {})
    finding = pending.get('previous_finding') or {}
    witness = finding.get('independent_witness') or {}
    assessment = finding.get('targeted_assessment') or {}
    return (pending.get('reason') == 'differential_witness_without_location_corroboration'
            and 'arithmetic' in report.get('unconfirmed', [])
            and 'arithmetic' not in report.get('findings', {}) and 'arithmetic' not in report.get('retained', [])
            and finding.get('basis') == 'corroborated_causal_witness'
            and finding.get('admissible_witnesses') == [dict(origin='differential', witness=witness)]
            and finding.get('native_cluster_status') in ('PENDING', 'REJECTED')
            and assessment.get('status') == 'INSUFFICIENT' and assessment.get('witness') is None
            and not has_status_assertion(witness) and isinstance(witness.get('operation'), dict)
            and witness['operation'] == witness.get('consequence'))


def _type(node):
    return node.get('typeDescriptions', {}).get('typeIdentifier', '')


def _operand(node, nodes):
    """Identity of a side-effect-free read, including mapping keys."""
    kind = node.get('nodeType')
    if kind == 'Identifier':
        ref = node.get('referencedDeclaration')
        if nodes.get(ref, {}).get('nodeType') == 'VariableDeclaration':
            return ('variable', ref)
    if kind == 'IndexAccess' and _type(node['baseExpression']).startswith('t_mapping'):
        base, key = (_operand(node[field], nodes) for field in ('baseExpression', 'indexExpression'))
        if base and key:
            return ('mapping', base, key)
    if kind == 'MemberAccess' and node.get('memberName') in ('value', 'sender'):
        base = node['expression']
        if (base.get('nodeType') == 'Identifier' and base.get('name') == 'msg'
                and base.get('referencedDeclaration', 0) < 0 and _type(base) == 't_magic_message'):
            return ('msg', node['memberName'])
    return None


def _preceding_guard(statement, parent, nodes):
    block = nodes.get(parent.get(statement['id']), {})
    statements = block.get('statements', [])
    if block.get('nodeType') == 'UncheckedBlock' and statements and statement['id'] == statements[0]['id']:
        statement = block
        block = nodes.get(parent.get(statement['id']), {})
        statements = block.get('statements', [])
    if block.get('nodeType') not in ('Block', 'UncheckedBlock'):
        return None
    for prev, current in zip(statements, statements[1:]):
        if current['id'] != statement['id'] or prev.get('nodeType') != 'ExpressionStatement':
            continue
        call = prev.get('expression', {})
        callee = call.get('expression', {})
        args = call.get('arguments', [])
        if (call.get('nodeType') == 'FunctionCall' and callee.get('nodeType') == 'Identifier'
                and callee.get('referencedDeclaration', 0) < 0 and callee.get('name') in ('require', 'assert')
                and args and all(a.get('nodeType') == 'Literal' for a in args[1:])):
            return args[0]
    return None


def _assignment_proof(statement, nodes, parent, version, allow_copy):
    expr = statement['expression']
    if expr.get('nodeType') != 'Assignment':
        return None
    dest, rhs = expr['leftHandSide'], expr['rightHandSide']
    if (not _operand(dest, nodes) or not re.fullmatch(r't_uint\d+', _type(dest))
            or _type(dest) != _type(rhs)):
        return None
    op = expr['operator']
    if op in ('+=', '-='):
        left, right, operator = dest, rhs, op[0]
    elif op == '=' and rhs.get('nodeType') == 'BinaryOperation' and not rhs.get('function'):
        left, right, operator = rhs['leftExpression'], rhs['rightExpression'], rhs['operator']
    elif op == '=' and allow_copy and _operand(rhs, nodes):
        return dict(basis='same_width_unsigned_copy')
    else:
        return None
    sides = (_operand(left, nodes), _operand(right, nodes))
    if operator not in ('+', '-') or not all(sides) or _type(left) != _type(right):
        return None
    ancestor = statement
    while ancestor.get('nodeType') not in ('UncheckedBlock', 'FunctionDefinition', 'ModifierDefinition'):
        ancestor = nodes.get(parent.get(ancestor['id']))
        if not ancestor:
            return None
    if version[:2] == [0, 8] and ancestor['nodeType'] != 'UncheckedBlock':
        return dict(basis='compiler_checked_unsigned_arithmetic')
    guard = _preceding_guard(statement, parent, nodes)
    if operator == '-' and guard and guard.get('nodeType') == 'BinaryOperation' and not guard.get('function'):
        bounds = tuple(_operand(guard[k], nodes) for k in ('leftExpression', 'rightExpression'))
        if ((guard['operator'] in ('>=', '>') and bounds == sides)
                or (guard['operator'] in ('<=', '<') and bounds == sides[::-1])):
            return dict(basis='dominating_unsigned_subtraction_bound', guard_ast_id=guard['id'])
    return None


def _prove_file(file, wrapper, locations, offset, version):
    tree = wrapper['ast']
    data = file['source'].encode()
    lines = file['source'].split('\n')
    starts = [0] + [m.end() for m in re.finditer(b'\n', data)]
    nodes, parent, statements = {}, {}, {}
    for node, owner in _ast_walk(tree):
        if 'id' not in node:
            continue
        nodes[node['id']], parent[node['id']] = node, owner
        if node.get('nodeType') == 'ExpressionStatement':
            start, length, unit = map(int, node['src'].split(':'))
            if unit == int(tree['src'].split(':')[-1]) and 0 <= start < start + length <= len(data):
                n = bisect_right(starts, start)
                if n == bisect_right(starts, start + length - 1):
                    statements.setdefault(n, []).append((node, start, length))
    proofs = []
    for loc, secondary in locations:
        n = loc['line'] - offset
        if (not 1 <= n <= len(lines) or loc.get('local_line', n) != n
                or loc.get('snapshot', file['snapshot_id']) != file['snapshot_id']
                or loc.get('quote') != lines[n-1] or len(statements.get(n, ())) != 1):
            return None
        stmt, start, length = statements[n][0]
        code = data[start:start+length].decode().strip().removesuffix(';')
        if code != loc['quote'].strip().removesuffix(';').strip():
            return None
        proof = _assignment_proof(stmt, nodes, parent, version, secondary)
        if not proof:
            return None
        proofs.append(dict(**proof, file=loc['file'], line=loc['line'], snapshot=file['snapshot_id'],
                           statement_ast_id=stmt['id'], source_byte_range=dict(start=start, length=length)))
    return proofs


def review_report(raw, candidate, report):
    if not eligible(report):
        return report
    if (not raw.get('id') or raw['id'] != candidate.get('id') or raw['id'] != report.get('id')
            or not any(c.get('family') == 'arithmetic' and 'SWC-101' in c.get('categories', [])
                       for c in candidate.get('categories', []))):
        return report
    try:
        primary, files = _source_files(raw)
    except ValueError:
        return report
    ordered = sorted(files.items())
    if report.get('snapshots') != [f['snapshot_id'] for _, f in ordered]:
        return report
    artifact = raw.get('compiler_ast') or {}
    if artifact.get('schema') != SCHEMA:
        return report
    checked = validate_artifact(artifact, files, primary)
    if checked['status'] != 'matched' or checked['compiler']['status'] != 'known':
        return report
    finding = report['pending']['arithmetic']['previous_finding']
    locations = [(finding['independent_witness']['operation'], False)]
    locations.extend((c, True) for c in finding['citations'])
    # This certificate replays whole-line observations. A narrower native
    # anchor needs its own binding to the AST node and coordinate convention.
    if any(type(loc.get('line')) is not int or any(k in loc for k in ('ast_id', 'anchor', 'start', 'end'))
           or loc.get('end_line', loc['line']) != loc['line'] for loc, _ in locations):
        return report
    proofs, offset = [], 0
    for i, (path, file) in enumerate(ordered, 1):
        local = [(loc, secondary) for loc, secondary in locations if loc.get('file') == f'F{i}']
        if local:
            result = _prove_file(file, checked['files'][path], local, offset, checked['compiler']['version'])
            if result is None:
                return report
            proofs.extend(result)
        offset += file['source'].count('\n') + 1
    if len(proofs) != len(locations):
        return report
    updated = deepcopy(report)
    updated['pending']['arithmetic']['unsigned_arithmetic_checks'] = dict(
        proofs=proofs, compiler_version=checked['compiler']['version'], compilation_id=artifact['integrity_sha256'])
    return updated
