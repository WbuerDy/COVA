"""Review the local effects that exact source citations establish for a time comparison."""
from bisect import bisect_right
from copy import deepcopy

from contract_evidence.collection.candidates import _source_files
from contract_evidence.collection.compiler_diagnostic_witnesses import _Source
from contract_evidence.compiler.compiler_ast import SCHEMA, validate_artifact
from contract_evidence.source.source_index import _ast_walk
from .diagnostic_publication import _source_lines

FAMILY = 'time_manipulation'


def _type(n):
    return n.get('typeDescriptions', {}).get('typeIdentifier', '')


def _builtin(n, name, ids):
    return (n.get('nodeType') == 'Identifier' and n.get('name') == name
            and type(n.get('referencedDeclaration')) is int and n['referencedDeclaration'] not in ids)


def _clock(n, ids):
    if _type(n) != 't_uint256':
        return False
    if _builtin(n, 'now', ids):
        return True
    base = n.get('expression') or {}
    return (n.get('nodeType') == 'MemberAccess' and n.get('memberName') == 'timestamp'
            and _builtin(base, 'block', ids) and _type(base) == 't_magic_block')


def _locations(finding):
    witnesses = finding.get('admissible_witnesses') or []
    if (finding.get('basis') != 'corroborated_causal_witness' or not witnesses or not finding.get('citations')
            or finding.get('native_cluster_status') == 'SUPPORTED'):
        return []
    reported = list(finding['citations'])
    for proof in witnesses:
        witness = proof.get('witness') or {}
        if (proof.get('origin') not in ('differential', 'full_source_supplement') or witness.get('native')
                or not witness.get('operation') or not witness.get('consequence')):
            return []
        reported.extend((witness['operation'], witness['consequence']))
    known = [p['witness'] for p in witnesses]
    targeted = (finding.get('targeted_assessment') or {}).get('witness')
    if any(w and w not in known for w in (finding.get('independent_witness'), targeted)):
        return []
    return reported


def _requirements(stmt, ids):
    if stmt.get('nodeType') == 'Return':
        return stmt.get('expression') or {}
    call = stmt.get('expression') or {}
    callee = call.get('expression') or {}
    args = call.get('arguments', [])
    if (stmt.get('nodeType') == 'ExpressionStatement' and call.get('nodeType') == 'FunctionCall'
            and _builtin(callee,'require',ids) and _type(callee).startswith('t_function_require_')
            and args and all(a.get('nodeType') == 'Literal' for a in args[1:])):
        return args[0]
    return {}


def _writes_scalar(target, decl):
    if not target:
        return False
    if target.get('nodeType') == 'TupleExpression':
        return any(_writes_scalar(part, decl) for part in target['components'])
    return target.get('nodeType') == 'Identifier' and target.get('referencedDeclaration') == decl


def _unchanged(fn, decl):
    for n, _ in _ast_walk(fn['body']):
        if n.get('nodeType') == 'InlineAssembly':
            return False
        target = n.get('leftHandSide') if n.get('nodeType') == 'Assignment' else (
            n.get('subExpression') if n.get('nodeType') == 'UnaryOperation' and n.get('operator') in ('delete','++','--') else None)
        if _writes_scalar(target, decl):
            return False
    return True


def _digest_input(e, known, ids):
    """Trace a scalar parameter through exact ABI encoding and hashing, never arbitrary user calls."""
    if e.get('nodeType') == 'Identifier':
        return known.get(e.get('referencedDeclaration'), set())
    f = e.get('expression') or {}
    if e.get('nodeType') != 'FunctionCall' or not e.get('arguments'):
        return set()
    if _builtin(f, 'keccak256', ids) and _type(f).startswith('t_function_keccak256_'):
        return _digest_input(e['arguments'][0], known, ids)
    base = f.get('expression') or {}
    if (f.get('nodeType') == 'MemberAccess' and f.get('memberName') in ('encode','encodePacked')
            and _type(f).startswith('t_function_abiencode') and _builtin(base, 'abi', ids) and _type(base) == 't_magic_abi'):
        return set().union(*(_digest_input(arg, known, ids) for arg in e['arguments']))
    return set()


def _signature(fn, stmt, param, ids):
    known = {param: {param}}
    for st in fn['body']['statements']:
        if st['id'] == stmt['id']:
            break
        if st.get('nodeType') != 'VariableDeclarationStatement' or len(st['declarations']) != 1:
            continue
        dst = st['declarations'][0]
        val = st.get('initialValue') or {}
        if not dst or not _unchanged(fn, dst['id']):
            continue
        f = val.get('expression') or {}
        if (_builtin(f, 'ecrecover', ids) and _type(f).startswith('t_function_ecrecover_')
                and val.get('nodeType') == 'FunctionCall' and len(val['arguments']) == 4
                and _type(val['arguments'][0]) == 't_bytes32' and _digest_input(val['arguments'][0], known, ids)):
            return dict(recovery_call_ast_id=val['id'], signer_variable_ast_id=dst['id'],
                        interpretation='The caller-supplied bound contributes to the digest passed to ecrecover.')
        if _type(dst) == 't_bytes32' and _digest_input(val, known, ids):
            known[dst['id']] = {param}


def _fact(fn, stmt, contract, tree, total_files, ids):
    e = _requirements(stmt, ids)
    if e.get('nodeType') != 'BinaryOperation' or e.get('function') is not None or _type(e) != 't_bool':
        return None
    l, r, op = e['leftExpression'], e['rightExpression'], e['operator']
    if not _clock(l, ids):
        if not _clock(r, ids):
            return None
        l, r = r, l
        op = {'>':'<','>=':'<=','<':'>','<=':'>=','==':'==','!=':'!='}.get(op)
    if op not in ('<','<=','>','>=','==','!='):
        return None
    if _clock(r, ids):
        return dict(kind='time_independent_comparison',fixed_result=op in ('<=','>=','=='))
    literal = r.get('nodeType') == 'Literal' and r.get('kind') == 'number' and not r.get('subdenomination')
    if literal and r.get('value') == '0' and op in ('>=','<'):
        return dict(kind='time_independent_comparison',fixed_result=op == '>=')
    params = {v['id'] for v in fn['parameters']['parameters'] if _type(v) == 't_uint256'}
    bound = r.get('referencedDeclaration')
    if (stmt['nodeType'] == 'ExpressionStatement' and op in ('<','<=') and r.get('nodeType') == 'Identifier'
            and bound in params and _type(r) == 't_uint256' and not fn.get('modifiers')
            and fn.get('visibility') in ('external','public') and _unchanged(fn,bound)):
        note = dict(kind='caller_supplied_time_limit',parameter_ast_id=bound,
                    interpretation='This condition checks block time against an unchanged caller-supplied upper bound. '
                                   'Acceptance close to that boundary can still depend on block time.')
        signature = _signature(fn, stmt, bound, ids)
        if signature:
            note['signature_digest'] = signature
        return note
    if (stmt['nodeType'] == 'Return' and total_files == 1 and literal
            and contract.get('contractKind') == 'contract' and not contract.get('baseContracts')
            and all(n.get('nodeType') in ('PragmaDirective','ContractDefinition') for n in tree['nodes'])
            and sum(n.get('nodeType') == 'ContractDefinition' for n in tree['nodes']) == 1
            and contract['nodes'] == [fn] and fn.get('stateMutability') == 'view' and not fn.get('modifiers')
            and fn.get('visibility') in ('public','external') and fn['body']['statements'] == [stmt]
            and fn.get('kind','function') == 'function' and not fn.get('isConstructor')
            and not fn['parameters']['parameters'] and len(fn['returnParameters']['parameters']) == 1
            and _type(fn['returnParameters']['parameters'][0]) == 't_bool'):
        return dict(kind='isolated_read_only_time_comparison',
                    interpretation='The entire supplied contract returns a time-dependent boolean. It has no state '
                                   'updates or asset transfers. Effects in an external consumer are unverified.')


def review_report(raw, material, report):
    locations = _locations(report.get('findings', {}).get(FAMILY, {}))
    if not locations or FAMILY not in report.get('retained', []) or not raw.get('id') or raw['id'] != report.get('id'):
        return report
    artifact = raw.get('compiler_ast') or {}
    if artifact.get('schema') != SCHEMA:
        return report
    try:
        units, aliases = _source_lines(raw, material)
        primary, files = _source_files(raw)
    except (KeyError, ValueError):
        return report
    if report.get('snapshots') != [u['snapshot'] for u in units.values()]:
        return report
    build = validate_artifact(artifact, files, primary)
    if build['status'] != 'matched' or not build['compiler'].get('version'):
        return report
    loc = locations[0]
    alias, line = loc.get('file'), loc.get('line')
    if alias not in aliases or type(line) is not int:
        return report
    path = aliases[alias]
    u = units[path]
    n = line-u['offset']
    if not 1 <= n <= len(u['lines']):
        return report
    source_line = u['lines'][n-1]
    normalized = source_line.strip().removesuffix(';').strip()
    for c in locations:
        if (c.get('file') != alias or c.get('line') != line or c.get('local_line',n) != n
                or c.get('snapshot',u['snapshot']) != u['snapshot']
                or c.get('source_line',source_line) != source_line or not isinstance(c.get('quote'), str)
                or c['quote'].strip().removesuffix(';').strip() != normalized
                or any(k in c for k in ('anchor','ast_id','end_line','start','end'))):
            return report
    src = _Source(files[path]['source'],raw['compiler_ast']['files'][path]['source_id'])
    tree = build['files'][path]['ast']
    ids = {node.get('id') for item in build['files'].values() for node, _ in _ast_walk(item['ast'])}
    for contract in (c for c in tree.get('nodes',[]) if c.get('nodeType') == 'ContractDefinition'):
        for fn in (f for f in contract['nodes'] if f.get('nodeType') == 'FunctionDefinition' and f.get('body')):
            for stmt in fn['body'].get('statements', []):
                span = src.span(stmt)
                if not span or bisect_right(src.starts,span[0]) != n or src.data[slice(*span)].decode().strip().removesuffix(';').strip() != normalized:
                    continue
                note = _fact(fn,stmt,contract,tree,len(files),ids)
                if not note:
                    return report
                note.update(file=alias, line=line, snapshot=u['snapshot'], statement_ast_id=stmt['id'], function_ast_id=fn['id'],
                    compilation_id=raw['compiler_ast']['integrity_sha256'], source_byte_range=dict(start=span[0],length=span[1]-span[0]))
                updated = deepcopy(report)
                if note['kind'] == 'caller_supplied_time_limit':
                    if note not in updated.setdefault('time_use_notes', []):
                        updated['time_use_notes'].append(note)
                    return updated
                old = updated['findings'].pop(FAMILY)
                updated['retained'].remove(FAMILY)
                updated['unconfirmed'] = sorted(set(updated['unconfirmed']) | {FAMILY})
                updated['pending'][FAMILY] = dict(reason=note['kind'], previous_finding=old, source_fact=note)
                return updated
    return report
