"""Publish source-bound compiler observations about discarded statuses and boolean guards."""
import bisect
from copy import deepcopy
import re

from contract_evidence.collection.candidates import _source_files
from contract_evidence.collection.compiler_diagnostic_witnesses import _Source, collect_compiler_witnesses
from contract_evidence.collection.declaration_witnesses import collect_declaration_witnesses
from contract_evidence.compiler.compiler_ast import SCHEMA, validate_artifact
from contract_evidence.source.source_index import _ast_walk, _call_configuration, _ungroup_expression
from . import diagnostic_publication as publication


_TOKEN_SIGNATURES = {
    'transfer': ('t_address', 't_uint256'), 'transferFrom': ('t_address', 't_address', 't_uint256'),
    'approve': ('t_address', 't_uint256'),
}
_TOKEN_READS = {'balanceOf': ('t_address',), 'allowance': ('t_address', 't_address')}
_LOW_LEVEL = {'call': 'barecall', 'staticcall': 'barestaticcall', 'delegatecall': 'baredelegatecall',
              'callcode': 'barecallcode', 'send': 'send'}


def _type(node):
    return (node.get('typeDescriptions') or {}).get('typeIdentifier', '')


def _abi_type(node):
    return _type(node).replace('t_address_payable', 't_address')


def _token_method(node):
    name = node.get('name')
    if node.get('visibility') not in ('public', 'external'):
        return None
    if node.get('nodeType') == 'FunctionDefinition':
        args = tuple(_abi_type(p) for p in node['parameters']['parameters'])
        returns = tuple(_abi_type(p) for p in node['returnParameters']['parameters'])
        read = node.get('stateMutability') in ('view', 'pure') or node.get('constant')
        if not read and args == _TOKEN_SIGNATURES.get(name) and returns == ('t_bool',):
            return name
        if read and args == _TOKEN_READS.get(name) and returns == ('t_uint256',):
            return name
    elif node.get('nodeType') == 'VariableDeclaration' and node.get('stateVariable') and name in _TOKEN_READS:
        typ = node['typeName']
        keys = []
        while typ.get('nodeType') == 'Mapping':
            keys.append(_abi_type(typ['keyType']))
            typ = typ['valueType']
        if tuple(keys) == _TOKEN_READS[name] and _abi_type(typ) == 't_uint256':
            return name
    return None


def _self_or_new(receiver, declarations):
    receiver = _ungroup_expression(receiver)
    while receiver.get('nodeType') == 'FunctionCall' and receiver.get('kind') == 'typeConversion':
        args = receiver['arguments']
        if len(args) != 1:
            return False
        receiver = _ungroup_expression(args[0])
    creation = receiver.get('expression') or {}
    if creation.get('nodeType') == 'FunctionCallOptions':
        creation = creation.get('expression') or {}
    return ((receiver.get('nodeType') == 'Identifier' and receiver.get('name') == 'this'
             and receiver.get('referencedDeclaration') not in declarations)
            or creation.get('nodeType') == 'NewExpression')


def _discarded(statement, declarations):
    call = _ungroup_expression(statement.get('expression') or {})
    if call.get('nodeType') != 'FunctionCall' or call.get('kind', 'functionCall') != 'functionCall':
        return
    fn = _ungroup_expression(call.get('expression') or {})
    while fn.get('nodeType') == 'FunctionCallOptions' or _call_configuration(fn):
        option = fn['expression']
        if fn.get('nodeType') == 'FunctionCall':
            option = _ungroup_expression(option)['expression']
        fn = _ungroup_expression(option)
    if fn.get('nodeType') != 'MemberAccess':
        return
    name = fn.get('memberName')
    typ = _type(fn)
    result = _type(call)
    receiver = fn.get('expression') or {}
    # Legacy Solidity also gave contract-typed receivers native address members.
    if (name in _LOW_LEVEL and fn.get('referencedDeclaration') is None
            and typ.startswith('t_function_' + _LOW_LEVEL[name] + '_')
            and result in ('t_bool', 't_tuple$_t_bool_$_t_bytes_memory_ptr_$')):
        return ('solc:discarded_low_level_status',
                f'The standalone address.{name} call discards its boolean success status.', {})
    target = declarations.get(fn.get('referencedDeclaration'), {})
    if (name not in _TOKEN_SIGNATURES or not typ.startswith('t_function_external_') or result != 't_bool'
            or target.get('nodeType') != 'FunctionDefinition' or target.get('name') != name
            or target.get('stateMutability') in ('view', 'pure') or target.get('constant')):
        return
    if _token_method(target) == name:
        receiver_id = re.fullmatch(r't_contract\$_.*_\$(\d+)', _type(receiver))
        owner = declarations.get(int(receiver_id[1]), {}) if receiver_id else {}
        bases = owner.get('linearizedBaseContracts', [])
        methods = sorted({method for cid in bases for node in declarations.get(cid, {}).get('nodes', [])
                          if (method := _token_method(node))})
        extra = dict(callee_ast_id=target['id'], matched_erc20_abi=methods)
        if (target.get('scope') not in bases or not {'transfer', 'transferFrom'}.issubset(methods)
                or not set(_TOKEN_READS).intersection(methods) or _self_or_new(receiver, declarations)):
            return ('solc:discarded_token_signature_only',
                    f'This external {name} call discards a boolean. Its signature alone does not establish '
                    'how the receiver signals failure.', extra)
        return ('solc:discarded_token_status',
                f'The standalone {name} call targets an ERC-20-shaped ABI and discards its boolean return. '
                'A false result would pass unhandled at this call site.', extra)


def _assigned_guard(node):
    kind = node.get('nodeType')
    if kind in ('IfStatement', 'WhileStatement', 'DoWhileStatement', 'ForStatement'):
        value = node.get('condition') or {}
    elif kind == 'FunctionCall':
        fn = node.get('expression') or {}
        if (fn.get('nodeType') != 'Identifier' or fn.get('name') not in ('require', 'assert')
                or not _type(fn).startswith('t_function_' + fn['name'] + '_') or not node.get('arguments')):
            return
        value = node['arguments'][0]
    else:
        return
    while value.get('nodeType') == 'TupleExpression' and len(value.get('components', [])) == 1:
        value = value['components'][0] or {}
    literal = value.get('rightHandSide') or {}
    if (value.get('nodeType') == 'Assignment' and value.get('operator') == '=' and _type(value) == 't_bool'
            and literal.get('kind') == 'bool' and literal.get('value') in ('false', 'true')):
        return value, ('solc:literal_assignment_in_guard',
                       f'The condition assigns {literal["value"]} and tests that assigned value. '
                       'Review the assignment for a possible comparison typo.', {})


def collect(raw, scope):
    enabled = set(scope) & {'SWC-104', 'SWC-129'}
    artifact = raw.get('compiler_ast') or {}
    if not enabled or artifact.get('schema') != SCHEMA:
        return []
    primary, files = _source_files(raw)
    build = validate_artifact(artifact, files, primary)
    if build['status'] != 'matched':
        return []
    trees = {path: item['ast'] for path, item in build['files'].items()}
    declarations = {node.get('id'): node for tree in trees.values() for node, _ in _ast_walk(tree)
                    if node.get('nodeType') in ('FunctionDefinition', 'ContractDefinition')}
    witnesses = []
    for path, tree in trees.items():
        source = _Source(files[path]['source'], artifact['files'][path]['source_id'])
        for node, _ in _ast_walk(tree):
            anchor, fact = node, None
            if 'SWC-104' in enabled and node.get('nodeType') == 'ExpressionStatement':
                category, fact = 'SWC-104', _discarded(node, declarations)
            elif 'SWC-129' in enabled:
                guard = _assigned_guard(node)
                if guard:
                    category, (anchor, fact) = 'SWC-129', guard
            span = source.span(anchor) if fact else None
            if span:
                basis, observation, extra = fact
                lo, hi = span
                line = bisect.bisect_right(source.starts, lo)
                witnesses.append(dict(category=category, file=path, line=line, quote=source.lines[line-1].removesuffix('\r'),
                    source_byte_range=dict(start=lo, length=hi-lo), snapshot_id=files[path]['snapshot_id'],
                    compilation_id=artifact['integrity_sha256'], ast_id=anchor['id'], basis=basis, observation=observation, **extra))
    return witnesses


def build_diagnostics(raw, scope):
    """Comprehensive compiler review: retain directly demonstrated properties as findings."""
    declarations = collect_compiler_witnesses(raw, set(scope) & {'SWC-100', 'SWC-108', 'SWC-119'})
    if 'SWC-102' in scope:
        declarations.extend(collect_declaration_witnesses(raw, ['SWC-102']))
    return declarations


def add_witnesses(raw, material, candidate, report, witnesses):
    """Merge verified operations into their native or one-to-one historical candidate family."""
    if not witnesses:
        return candidate, report
    units, _ = publication._source_lines(raw, material)
    if (raw.get('id') != candidate['id'] or candidate['id'] != report['id']
            or report['snapshots'] != [s['snapshot'] for s in material['sources']]):
        raise ValueError('Compiler evidence, candidate and report do not refer to the same input')
    version = raw['compiler_ast']['provenance']['compiler']['version']
    if any(unit.get('compiler') != version for unit in material['sources']):
        raise ValueError('Different compiler selected in judgment material and build evidence')
    row, updated = deepcopy(candidate), deepcopy(report)
    cards = {c['family']: c for c in row['categories']}
    for witness in witnesses:
        site = publication._native_site(witness, units)
        if not site or witness['compilation_id'] != raw['compiler_ast']['integrity_sha256']:
            raise ValueError('Compiler witness differs from the archived source or selected compilation')
        site['native'] = [witness]
        native = site['category']
        family = 'unchecked_low_level_calls' if native == 'SWC-104' and native not in cards else native
        if family not in cards:
            cards[family] = dict(family=family, categories=[native], entry_ids=[], report_ids=[], source_sites=[], neural_sites=[])
            row['categories'].append(cards[family])
        card = cards[family]
        sid = site['site_id']
        signal = publication._candidate_site(site)
        existing = next((s for s in card['source_sites'] if s['signal_id'] == sid), None)
        if existing is None:
            card['source_sites'].append(signal)
        elif existing != signal:
            raise ValueError('Conflicting source coordinates for compiler signal')
        if sid not in card['entry_ids']:
            card['entry_ids'].append(sid)
        advisory = {'solc:builtin_now_migration': 'migration_notes',
                    'solc:discarded_token_signature_only': 'unverified_token_statuses'}.get(witness['basis'])
        if advisory:
            note = dict(site_id=sid, witness=witness)
            if note not in updated.setdefault(advisory, []):
                updated[advisory].append(note)
            if family not in updated['findings'] and family not in updated['unconfirmed']:
                updated['unconfirmed'].append(family)
            continue
        if family not in updated['findings']:
            updated['retained'].append(family)
            if family in updated['unconfirmed']:
                updated['unconfirmed'].remove(family)
            updated['pending'].pop(family, None)
            updated['findings'][family] = dict(basis='verified_compiler_operation', views=['compiler'],
                                               citations=[], admissible_witnesses=[])
        finding = updated['findings'][family]
        proof = dict(origin='verified_compiler_operation', witness=witness)
        citation = dict(file=site['file'], line=site['line'], local_line=site['local_line'], snapshot=site['snapshot'],
                        quote=site['quote'], claim=witness['observation'], origin='verified_compiler_operation', site_id=sid)
        if proof not in finding.setdefault('admissible_witnesses', []):
            finding['admissible_witnesses'].append(proof)
        if citation not in finding.setdefault('citations', []):
            finding['citations'].append(citation)
    return row, updated
