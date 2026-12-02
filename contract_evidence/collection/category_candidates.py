"""Build a contract-level list of review questions with their original evidence."""
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re

from contract_evidence.common.schema import digest
from contract_evidence.common.taxonomy import SMARTBUGS_FAMILIES
from contract_evidence.compiler.compiler_builtins import _legacy_hash_reference, hash_builtin_role
from contract_evidence.source.alignment_scopes import ScopeIdentityError, function_owner_id, verified_ast_context
from contract_evidence.source.blind_spots.builtins import magic, native_call
from contract_evidence.source.blind_spots.context import Context
from contract_evidence.source.source_index import _ast_walk, _attrs, _callee, _mask, _node_kind
from contract_evidence.source.semantic_dependencies import _children
from .candidate_discovery import _categories, _storage_questions
from .semantic_alignment import _origin_tools
from .review_evidence import bound_site, bounded_chains, initializer_operations, source_review_chains

_FAMILY = {c: f for f, labels in SMARTBUGS_FAMILIES.items() for c in labels}
_FAMILY['SWC-109'] = 'uninitialized_storage'
_WORD = r'[a-zA-Z_$][\w$]*'


def _entry(raw, decl, header):
    attrs = _attrs(raw)
    return (decl['kind'] == 'FunctionDefinition' and decl['name'] != decl.get('contract')
            and attrs.get('visibility') in ('external', 'public') and not attrs.get('isConstructor')
            and attrs.get('kind') != 'constructor' and not re.search(r'\bconstructor\b', header))


def _unmodified_header(header):
    # Restrict to a direct ABI entry with a fully understood qualifier list.
    return re.fullmatch(r'function\s+' + _WORD + r'\s*\([^()]*\)\s*'
                        r'(?:(?:public|external|payable|virtual)\s*)*'
                        r'(?:returns\s*\([^()]*\)\s*)?', header.strip()) is not None


def _legacy_ledger(header, body, writes, states):
    params = re.search(r'\(\s*address\s+(' + _WORD + r')\s*,\s*uint\d*\s+(' + _WORD + r')\s*\)', header)
    if not params or not _unmodified_header(header) or re.search(r'\b(?:assembly|calldatasize)\b|msg\s*\.\s*data', body):
        return
    who, amount = params.groups()
    for key, typ in states.items():
        if not re.fullmatch(r'mapping\(address => uint\d*\)', typ or ''):
            continue
        debit = f'{key}[msg.sender]-={amount}'
        credit = f'{key}[{who}]+={amount}'
        if debit in writes and credit in writes:
            yield 'short_address', 'legacy_address_amount_ledger', writes[credit]


def _authority_write(header, body, writes, authority):
    if not _unmodified_header(header):
        return
    param = re.search(r'\(\s*address(?:\s+payable)?\s+(' + _WORD + r')\s*\)', header)
    if not param:
        return
    value = param[1]
    # Accept a direct setter, optionally with a nonzero argument guard and return.
    for slot in authority:
        assignments = [f'{slot}={value}', f'{slot}[{value}]=msg.sender']
        for assignment in assignments:
            if assignment not in writes:
                continue
            allowed = (r'\{(?:require\(' + re.escape(value) + r'!=(?:0|address\(0\))\);)?' +
                       re.escape(assignment) + r';(?:returntrue;)?\}')
            if re.fullmatch(allowed, re.sub(r'\s+', '', body)):
                # Missing authorization has no specific withdrawal/default-visibility
                # subtype until the effect has been assessed.
                yield 'access_control', 'external_write_to_authorization_state', writes[assignment]


def _native_keccak(call, ctx, index):
    callee = _callee(call)
    attrs = _attrs(callee)
    ref = attrs.get('referencedDeclaration')
    if _node_kind(callee) != 'Identifier' or ref in ctx['raw']:
        return False
    name = attrs.get('name', attrs.get('value'))
    if name == 'sha3':
        return hash_builtin_role(callee, index=index) == 'keccak256'
    if name != 'keccak256':
        return False
    if 'nodeType' in callee:
        return attrs.get('typeDescriptions', {}).get('typeIdentifier', '').startswith('t_function_sha3_')
    return (attrs.get('type') in ('function () pure returns (bytes32)', 'function () returns (bytes32)')
            and (type(ref) is int and ref < 0 or _legacy_hash_reference(index, ref, name=name)))


def _ordering(header, body, anchors, states, consumers, ctx, index):
    if not _unmodified_header(header):
        return
    signature = header.partition('(')[2].partition(')')[0]
    params = re.findall(r'\b(?:string|bytes\d*|uint\d*)\s+(?:memory\s+|calldata\s+)?(' + _WORD + r')\b', signature)
    payouts = [text for text, a in anchors if a['kind'] == 'external_call'
               and re.match(r'msg\.sender\.(?:transfer|send)\(', text)]
    compact_body = re.sub(r'\s+', '', body)
    for param in params:
        hashed = r'(?:sha3|keccak256)\(' + re.escape(param) + r'\)'
        for text, anchor in anchors:
            direct_payment = any(compact_body == '{' + text + ';' + pay + ';}' for pay in payouts)
            if direct_payment and any(re.fullmatch(r'require\((?:' + re.escape(name) + '==' + hashed +
                                         '|' + hashed + '==' + re.escape(name) + r')\)', text)
                            for name, typ in states.items() if typ == 'bytes32'):
                guard = ctx['raw'][anchor['ast_id']]
                if (_attrs(_callee(guard)).get('referencedDeclaration') not in ctx['raw']
                        and any(_native_keccak(call, ctx, index) for call, _ in _ast_walk(guard)
                                if _node_kind(call) == 'FunctionCall')):
                    yield 'SWC-114', 'public_hash_preimage_caller_payment', anchor
            if anchor['kind'] == 'state_write' and 'payable' in header:
                for slot, selector in consumers:
                    pattern = (re.escape(slot) + r'\[(' + _WORD + r')\]=' + _WORD +
                               r'\(msg\.sender,' + re.escape(param) + r'\)')
                    insert = re.fullmatch(pattern, text)
                    if (insert and re.search(r'\b' + re.escape(insert[1]) + r'\s*\+\+', body)
                            and re.search(r'\b' + re.escape(selector) + r'\s*\(', body)):
                        yield 'SWC-114', 'public_sequential_inputs_feed_indexed_payout', anchor


def _zero_first_guard(masked, decl, anchor, assignment):
    slot, _, value = assignment.partition('=')
    guards = {f'{value}==0||{slot}==0', f'{slot}==0||{value}==0',
              f'!(({value}!=0)&&({slot}!=0))', f'{slot}==0'}
    prefix = re.sub(r'\s+', '', masked[decl['start']:anchor['start']]).partition('{')[2]
    return any(prefix == f'{check}({guard});' for check in ('require', 'assert') for guard in guards)


def _direct_chain_hash(anchor, ctx, masked, index):
    """A native hash consumes a local initialized in the preceding statement."""
    node = ctx['nodes'][anchor['ast_id']]
    call = ctx['raw'][node['id']]
    parent = ctx['nodes'].get(node['parent_id'], {})
    if parent.get('kind') not in ('VariableDeclarationStatement', 'Return', 'Assignment'):
        return False
    for arg in call.get('arguments', _children(call)[1:]):
        target = ctx['nodes'].get(_attrs(arg).get('referencedDeclaration'))
        if _node_kind(arg) != 'Identifier' or not target or target['kind'] != 'VariableDeclaration':
            continue
        definition = ctx['nodes'].get(target['parent_id'], {})
        if (definition.get('kind') != 'VariableDeclarationStatement'
                or definition['parent_id'] != parent['parent_id']
                or definition['end'] > parent['start']
                or masked[definition['end']:parent['start']].strip() not in ('', ';')):
            continue
        init = ctx['raw'][definition['id']]
        value = init.get('initialValue') or _children(init)[-1]
        if _node_kind(value) != 'MemberAccess':
            continue
        base = ctx['nodes'].get(_callee(value).get('id'), {})
        typ = base.get('type')
        if isinstance(typ, dict):
            typ = typ.get('typeString')
        if (typ == 'block'
                and _attrs(value).get('memberName', _attrs(value).get('member_name')) in ('difficulty', 'prevrandao')):
            return _native_keccak(call, ctx, index)
    return False


def _reads_both_inputs(group, slot, first, second):
    pattern = re.compile(re.escape(slot) + r'\[(\d+)\]\.(' + _WORD + ')')
    for text, anchor in group:
        if anchor['kind'] == 'arithmetic':
            fields = set(pattern.findall(text))
            if any((second, field) in fields for index, field in fields if index == first):
                return True
    return False


def _source_questions(index, ctx):
    masked = _mask(index['source'])
    decls = {d['id']: d for d in index['declarations'] if d.get('ast_id') in ctx['nodes']}
    by_decl = defaultdict(list)
    anchors = []
    for a in index['anchors']:
        node = ctx['nodes'].get(a.get('ast_id'))
        if (a['declaration_id'] in decls and node and
                (node['start'], node['end']) == (a['start'], a['end'])):
            text = re.sub(r'\s+', '', masked[a['start']:a['end']])
            by_decl[a['declaration_id']].append((text, a))
            anchors.append(a)
    storage = _storage_questions(anchors, decls, masked)
    states = defaultdict(dict)
    state_ids = defaultdict(dict)
    authority = defaultdict(set)
    consumers = defaultdict(set)
    for n in ctx['nodes'].values():
        contract = ctx['nodes'].get(n.get('parent_id'), {})
        if n['kind'] == 'VariableDeclaration' and contract.get('kind') == 'ContractDefinition':
            state_ids[contract['id']][n['name']] = n['id']
            typ = n.get('type')
            states[contract['id']][n['name']] = typ.get('typeString') if isinstance(typ, dict) else typ
    for key, decl in decls.items():
        owner = ctx['nodes'][decl['ast_id']]['parent_id']
        for text, a in by_decl[key]:
            if decl['kind'] == 'ModifierDefinition':
                refs = {_attrs(n).get('referencedDeclaration') for n, _ in _ast_walk(ctx['raw'][a['ast_id']])}
                for slot in states[owner]:
                    if state_ids[owner][slot] not in refs:
                        continue
                    name = re.escape(slot)
                    if re.fullmatch(r'(?:require|assert)\((?:msg\.sender==' + name + '|' + name +
                                    r'==msg\.sender|' + name + r'\[msg\.sender\](?:!=0)?)\)', text):
                        authority[owner].add(slot)
            if a['kind'] == 'external_call':
                payment = re.match(r'(' + _WORD + r')\[(\d+)\]\.' + _WORD + r'\.(?:transfer|send)\(', text)
                if payment and payment[1] in states[owner]:
                    # Require a choice between at least two slots of the same stored array.
                    other_payouts = (re.match(re.escape(payment[1]) + r'\[(\d+)\]\.' +
                                               _WORD + r'\.(?:transfer|send)\(', t)
                                     for t, site in by_decl[key] if site['kind'] == 'external_call')
                    if any(m and m[1] != payment[2] and _reads_both_inputs(by_decl[key], payment[1], payment[2], m[1])
                           for m in other_payouts):
                        consumers[owner].add((payment[1], decl['name']))
    provenance = index['compiler_ast'].get('provenance', {})
    version = (provenance.get('compiler') or {}).get('version', provenance.get('tool_version', ''))
    for key, decl in decls.items():
        group = by_decl[key]
        raw = ctx['raw'][decl['ast_id']]
        owner = ctx['nodes'][decl['ast_id']]['parent_id']
        head, sep, tail = masked[decl['start']:decl['end']].partition('{')
        if not sep:
            continue
        body = '{' + tail
        writes = {text:a for text,a in group if a['kind'] == 'state_write'}
        constructor = _attrs(raw).get('isConstructor') or _attrs(raw).get('kind') == 'constructor' or decl['name'] == decl.get('contract')
        for text, a in group:
            for cat in sorted(storage.get(a['id'], ())):
                if cat == 'SWC-128' and constructor:
                    continue
                if cat == 'SWC-114' and _zero_first_guard(masked, decl, a, text):
                    continue
                yield cat, 'storage_operations', a
            if a['kind'] == 'call' and re.match(r'(?:block\.)?blockhash\(', text):
                node = ctx['nodes'][a['ast_id']]
                parent = ctx['nodes'].get(node['parent_id'], {})
                if (parent.get('kind') != 'ExpressionStatement' and
                        hash_builtin_role(_callee(ctx['raw'][a['ast_id']]), index=index) == 'blockhash'):
                    yield 'SWC-120', 'chain_block_hash', a
            if a['kind'] == 'call' and re.match(r'(?:keccak256|sha3)\(', text):
                if _direct_chain_hash(a, ctx, masked, index):
                    yield 'SWC-120', 'chain_metadata_hash_input', a
        if _entry(raw, decl, head):
            yield from _authority_write(head, body, writes, authority[owner])
            yield from _ordering(head, body, group, states[owner], consumers[owner], ctx, index)
            if re.fullmatch(r'0\.4\.\d+', version or ''):
                yield from _legacy_ledger(head, body, writes, states[owner])


def _check_pool_binding(aligned, pool):
    groups = aligned['semantic_alignment']['groups']
    if pool['audit']['native_group_snapshot_sha256'] != digest(groups):
        raise ValueError('candidate pool native groups do not match the aligned input')
    for signal in pool['signals']:
        if signal.get('status') == 'abstained':
            continue
        binding = signal['binding']
        file = aligned['files'].get(binding['file'])
        if not file or file['snapshot_id'] != binding['snapshot_id']:
            raise ValueError('candidate pool neural source snapshot mismatch')


def load_archived_pool(directory, identifier, aligned):
    """Read a finalized per-arm pool, checking its seal and source identities."""
    directory = Path(directory)
    if (not isinstance(identifier, str) or not identifier or identifier in ('.','..')
            or Path(identifier).name != identifier):
        raise ValueError('expected a single record identifier')
    root = directory.parent.parent
    path = directory / (identifier + '.json')
    manifest = json.loads((root / 'outputs-seal.json').read_text())
    expected = manifest['files'].get(path.relative_to(root).as_posix())
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise ValueError('candidate pool file does not match the output seal')
    wrapper = json.loads(raw)
    if wrapper['validation']['issues']:
        raise ValueError('archived candidate pool failed validation')
    pool = wrapper['pool']
    _check_pool_binding(aligned, pool)
    return pool


def _direct_reports(aligned):
    reports = aligned.get('normalized_evidence', [])
    runs = aligned.get('tool_runs', [])
    origins = _origin_tools(reports, runs)
    failures = {r['id'] for r in runs if r['status'] in {'failed', 'timeout', 'unsupported'}}
    excluded = set(aligned.get('excluded_category_report_ids', []))
    return {r['id']: r['category'] for r in reports
            if r['id'] not in excluded and origins[r['id']] and r.get('polarity', 'support') == 'support'
            and r.get('status', 'ok') == 'ok' and r.get('tool_run_id') not in failures
            and r['file'] in aligned['files'] and
            r.get('snapshot_id') in (None, aligned['files'][r['file']]['snapshot_id'])}


def _operation_matches(category, node, anchor, decl, masked, ctx, builtins, callback_sites):
    raw = ctx['raw'][node['id']]
    if category == 'SWC-101':
        typ = node.get('type')
        typ = typ.get('typeString') if isinstance(typ, dict) else typ
        return (re.fullmatch(r'u?int(?:\d+)?', typ or '') and _attrs(raw).get('operator') in
                {'+', '-', '*', '**', '+=', '-=', '*=', '++', '--'})
    if category in {'SWC-116', 'SWC-115', 'SWC-120'}:
        role = magic(builtins, raw)
        if category == 'SWC-115':
            return role == 'tx.origin'
        if role not in {'block.number', 'block.timestamp'}:
            return False
        if category == 'SWC-116':
            return True
        parent = ctx['raw'].get(node['parent_id'], {})
        return ((_node_kind(parent) == 'BinaryOperation' and _attrs(parent).get('operator') == '%') or
                (_node_kind(parent) == 'FunctionCall' and _native_keccak(parent, ctx, builtins.index)))
    if category == 'SWC-107':
        return node['id'] in callback_sites
    if anchor['kind'] in {'external_call', 'destruction'}:
        call = native_call(builtins, raw) or {}
        role = call.get('role')
        if category == 'SWC-104':
            return role in {'call', 'send', 'delegatecall', 'callcode', 'staticcall'}
        if category == 'SWC-112':
            return role == 'delegatecall'
        if category == 'SWC-105':
            return role in {'send', 'transfer', 'call', 'callcode'} and call.get('value') is not None
        if category == 'SWC-106':
            return role in {'selfdestruct', 'suicide'}
        if not role or (category == 'SWC-113' and role != 'transfer'):
            return False
    return category in _categories(anchor, decl, masked)


def _matching_operations(signals, index, ctx, graph, review=False):
    """Match each proposed subtype to the actual operation at its bound AST node."""
    anchors = defaultdict(list)
    for anchor in index['anchors']:
        anchors[anchor.get('ast_id')].append(anchor)
    declarations = {d['id']: d for d in index['declarations']}
    masked = _mask(index['source'])
    builtins = Context(index, signals[0]['binding']['file'], graph)
    callback_sites = {graph['nodes'][edge['source']]['ast_id'] for edge in graph.get('edges', [])
                      if edge.get('kind') == 'effect' and edge.get('witness') == 'storage_value_call_then_write'}
    for signal in signals:
        proposal, binding = signal['proposal'], signal['binding']
        ident, category = proposal['ast_node_id'], proposal['swc_id']
        node = ctx['nodes'].get(ident)
        if not node or (binding['kind'], binding['start'], binding['end']) != (
                node['kind'], node['start'], node['end']):
            continue
        for anchor in anchors[ident]:
            decl = declarations[anchor['declaration_id']]
            if (decl.get('ast_id') != binding['function_ast_id'] or
                    (anchor['start'], anchor['end']) != (node['start'], node['end'])):
                continue
            if _operation_matches(category, node, anchor, decl, masked, ctx, builtins, callback_sites):
                site = dict(category=category, signal_id=signal['id'], file=binding['file'],
                            snapshot_id=ctx['snapshot_id'], compilation_id=ctx['compilation_id'],
                            ast_id=ident, function_ast_id=binding['function_ast_id'], start=node['start'],
                            end=node['end'], lines=node['lines'], quote=index['source'][node['start']:node['end']],
                            static_vote=False)
                yield (signal['id'], category), [site]
                break
        else:
            if not (review and category == 'SWC-101' and node['kind'] == 'VariableDeclarationStatement'
                    and function_owner_id(node, ctx['nodes']) == binding['function_ast_id']):
                continue
            sites = []
            for operation in initializer_operations(ctx['raw'][ident], ctx):
                for anchor in anchors[operation['id']]:
                    decl = declarations[anchor['declaration_id']]
                    if decl['ast_id'] != binding['function_ast_id'] or not _operation_matches(
                            category, operation, anchor, decl, masked, ctx, builtins, callback_sites):
                        continue
                    site = bound_site(anchor, ctx, binding['file'], index['source'])
                    if site:
                        sites.append(dict(site, category=category, signal_id=signal['id'],
                            proposed_ast_id=ident, proposed_lines=node['lines'],
                            rule='typed_arithmetic_in_proposed_initializer', static_vote=False))
                        break
            # An ambiguous statement with many numeric operations supplies no short citation.
            if 0 < len(sites) <= 2:
                yield (signal['id'], category), sites


def build_category_candidates(aligned, pool=None, *, shortlist=False, profile='v1', reserve_tool_coordinates=False):
    """Group review questions, optionally selecting families for first-pass evidence review."""
    operations = profile in ('evidence-operations-v4', 'evidence-review-v4')
    if not operations and profile not in ('v1', 'evidence-review-v2', 'evidence-review-v3'):
        raise ValueError('unknown candidate profile')
    review = profile != 'v1'
    if review and not shortlist:
        raise ValueError(f'{profile} requires shortlist mode')
    if pool is not None:
        _check_pool_binding(aligned, pool)
    rows = {}

    def row(category):
        family = _FAMILY.get(category, category)
        if family not in rows:
            rows[family] = dict(family=family, categories=set(), entry_ids=set(), source_sites=[])
        rows[family]['categories'].add(category)
        return rows[family]

    entries = (aligned['semantic_alignment']['groups'] if pool is None else pool['entries'])
    reports = _direct_reports(aligned) if shortlist else {}
    report_ids = defaultdict(set)
    signals_by_file = defaultdict(list)
    if shortlist and pool is not None:
        for signal in pool['signals']:
            if signal.get('status') == 'pending' and signal.get('proposal') and not signal.get('context_only'):
                signals_by_file[signal['binding']['file']].append(signal)
    for entry in entries:
        cats = set(entry['categories'])
        if shortlist:
            supported = set()
            for record_id in entry.get('record_ids', []):
                category = reports.get(record_id)
                if category in cats:
                    supported.add(category)
                    report_ids[_FAMILY.get(category, category)].add(record_id)
            cats = supported
        else:
            cats.update(h['swc_id'] for h in entry.get('neural_hypotheses', []))
        for category in cats - {'unknown', 'no_target', None}:
            row(category)['entry_ids'].add(entry['id'])
    seen = set()
    matched = {}
    chains = []
    contexts = {}
    for path, file in sorted(aligned['files'].items()):
        index = file['index']
        try:
            ctx = verified_ast_context(index, source=file['source'], snapshot_id=file['snapshot_id'])
        except ScopeIdentityError:
            continue
        if reserve_tool_coordinates:
            contexts[path] = ctx
        if signals_by_file[path]:
            graph = aligned['semantic_alignment'].get('graphs', {}).get(path, {})
            matched.update(_matching_operations(signals_by_file[path], index, ctx, graph, review))
        if review:
            chains.extend(source_review_chains(index, ctx, path,
                localize_policies=profile == 'evidence-review-v3' or operations, retrieve_operations=operations))
        owners = {d['id']: d for d in index['declarations']}
        for category, rule, anchor in _source_questions(index, ctx):
            key = (category, rule, path, anchor['id'])
            if key in seen:
                continue
            seen.add(key)
            row(category)['source_sites'].append(dict(category=category, rule=rule, file=path,
                snapshot_id=ctx['snapshot_id'], compilation_id=ctx['compilation_id'], ast_id=anchor['ast_id'],
                function_ast_id=owners[anchor['declaration_id']]['ast_id'],
                start=anchor['start'], end=anchor['end'], lines=anchor['lines'],
                quote=file['source'][anchor['start']:anchor['end']], static_vote=False))
    # All direct reports and source questions survive, even on contracts with many families.
    # Only introduce model-only families when the first pass still has fewer than three.
    primary = set(rows)
    neural_sites = defaultdict(dict)
    if matched:
        for entry in entries:
            for hypothesis in entry.get('neural_hypotheses', []):
                category = hypothesis['swc_id']
                family = _FAMILY.get(category, category)
                key = (hypothesis['signal_id'], category)
                if key in matched and (len(primary) < 3 or family in primary):
                    row(category)['entry_ids'].add(entry['id'])
                    for site in matched[key]:
                        neural_sites[family][(key, site['ast_id'])] = site
    for site in bounded_chains(chains, rank_operations=profile == 'evidence-review-v4'):
        row(site['category'])['source_sites'].append(site)
    if shortlist:
        for family, item in rows.items():
            item['report_ids'] = sorted(report_ids[family])
            item['neural_sites'] = sorted(neural_sites[family].values(),
                key=lambda s: (s['file'], s['start'], s['end'], s['signal_id']))
    if reserve_tool_coordinates:
        from .native_review import concrete_operation, native_review_sites
        native = native_review_sites(aligned, contexts=contexts)
        for family, item in rows.items():
            item['native_sites'] = native.get(family, [])
            for site in [*item['source_sites'], *item.get('neural_sites', [])]:
                for point in [site, *site.get('related_evidence', ())]:
                    point['concrete'] = concrete_operation(contexts[point['file']]['raw'][point['ast_id']])
    if operations or reserve_tool_coordinates:
        from .operation_ranking import top_operations
        for item in rows.values():
            item['operation_shortlist'] = [dict(file=s['file'], snapshot_id=s['snapshot_id'], ast_id=s['ast_id'])
                                           for s in top_operations(item)]
    return [dict(item, categories=sorted(item['categories']), entry_ids=sorted(item['entry_ids']))
            for _, item in sorted(rows.items())]
