"""Verified source subregions attached to unchanged candidate operations.

Scope membership supplies context only. It adds neither a dependency edge nor a
vulnerability hypothesis, static vote, or blanket function-body coverage.
"""
import copy
import hashlib
import json

from contract_evidence.collection.candidates import _source_files
from contract_evidence.collection.neural_candidates import _source_check, augment_candidate_pool
from contract_evidence.compiler.compiler_ast import validate_artifact
from contract_evidence.evaluations.neural_candidate_validation import _operation
from contract_evidence.evaluations.neural_recall_validation import build_pool_geometry
from .alignment_scopes import verified_ast_context
from .program import build_program_index
from .source_index import _ast_walk, _attrs, _mask, _node_kind, _pairs
from .semantic_dependencies import _children


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False)


def _hash(value):
    return hashlib.sha256(_canonical(value).encode('utf-8')).hexdigest()


def source_catalog(record, native):
    """Reconstruct every validated source unit and compilation-scoped AST refs.

    ``files`` contains source/snapshot_id/index/context/compilation_id; ``refs``
    maps (compilation_id, integer AST id) to (path, normalized node, raw node).
    Invalid source identity raises ValueError and supplies no partial catalog.
    """
    primary, inputs = _source_files(record)
    checked = validate_artifact(record.get('compiler_ast'), inputs, primary)
    if checked['status'] != 'matched' or set(checked['files']) != set(inputs):
        raise ValueError('structural_context_requires_complete_validated_compiler_sources')
    _source_check(record, native)
    files, refs = {}, {}
    for path, file in sorted(inputs.items()):
        index = build_program_index(file['source'], file['snapshot_id'], checked['files'][path])
        context = verified_ast_context(index, source=file['source'], snapshot_id=file['snapshot_id'])
        supplied = verified_ast_context(native['files'][path]['index'], source=file['source'], snapshot_id=file['snapshot_id'])
        if context != supplied:
            raise ValueError('native_ast_context_differs_from_original_compiler_input')
        files[path] = dict(file, index=index, context=context, compilation_id=context['compilation_id'])
        for ident, node in context['nodes'].items():
            key = (context['compilation_id'], ident)
            if key in refs:
                raise ValueError('duplicate_compilation_scoped_ast_id')
            refs[key] = (path, node, context['raw'][ident])
    return dict(files=files, refs=refs)


def selected_origins(record, native, pool, atomic, catalog=None):
    """Verify authority and recover exactly the existing eligible origin pairs.

    The native baseline is reconstructed from original groups/static votes with
    no model signals. Atomic equality is checked against the unchanged policy,
    independently of the producer's atomic spans or baseline snapshots.
    """
    trusted = source_catalog(record, native)
    if catalog is not None and catalog != trusted:
        raise ValueError('untrusted_structural_source_catalog')
    baseline = augment_candidate_pool(record, native, [])
    baseline_ids = {e['native_group_id']:e['id'] for e in baseline['entries']}
    signals = {s.get('id'):s for s in pool.get('signals', []) if s.get('proposal') is not None}
    entry_ids = set()
    for entry in pool['entries']:
        ident, gid = entry.get('id'), entry.get('native_group_id')
        if not isinstance(ident, str) or not ident or ident in entry_ids:
            raise ValueError('candidate_entry_identity_invalid_or_duplicated')
        entry_ids.add(ident)
        if gid is not None:
            if ident != baseline_ids.get(gid):
                raise ValueError('native_candidate_entry_identity_changed')
        elif ident not in signals or any(a.get('signal_id') != ident for a in entry.get('neural_anchors', [])):
            raise ValueError('neural_candidate_entry_identity_unbound')
    rebuilt = build_pool_geometry(record, native, pool, baseline)['atomic']
    if atomic != rebuilt:
        raise ValueError('atomic_geometry_differs_from_independent_original_input')
    groups = {g['id']:g for g in native['semantic_alignment']['groups']}
    invalid = set(rebuilt['invalid_native_group_ids'])
    result = []
    for entry in pool['entries']:
        for origin in ('native', 'neural'):
            for anchor in entry.get(origin + '_anchors', []):
                gid = entry.get('native_group_id')
                if origin == 'native' and (gid in invalid or groups.get(gid, {}).get('opaque_tier') in {'NOISE', 'BOUNDARY'}):
                    continue
                if not _operation(anchor):
                    continue
                ident = anchor.get('ast_node_id') if origin == 'neural' else anchor.get('ast_id')
                anchor_id = 'neural:' + anchor['signal_id'] if origin == 'neural' else anchor.get('id')
                path = anchor.get('file')
                file = trusted['files'].get(path)
                node = file['context']['nodes'].get(ident) if file else None
                if (not node or not isinstance(entry.get('id'), str) or not entry['id']
                        or not isinstance(anchor_id, str) or not anchor_id
                        or anchor.get('snapshot_id') != file['snapshot_id']
                        or (anchor.get('start'), anchor.get('end'), anchor.get('kind')) !=
                           (node['start'], node['end'], node['kind'])):
                    raise ValueError('selected_origin_source_binding_invalid')
                owner, seen = node, set()
                while owner and owner['id'] not in seen and owner['kind'] not in {'FunctionDefinition', 'ModifierDefinition'}:
                    seen.add(owner['id'])
                    owner = file['context']['nodes'].get(owner.get('parent_id'))
                owner_id = owner['id'] if owner else None
                if anchor.get('function_ast_id') != owner_id:
                    raise ValueError('selected_origin_owner_binding_invalid')
                result.append(dict(entry_id=entry['id'], anchor_id=anchor_id, file=path,
                    snapshot_id=file['snapshot_id'], ast_id=ident, kind=node['kind'],
                    start=node['start'], end=node['end'], function_ast_id=owner_id))
    return sorted(result, key=_canonical)


def _associations(values):
    if not isinstance(values, list) or not values:
        raise ValueError('context_requires_actual_associations')
    pairs = set()
    for item in values:
        if (not isinstance(item, dict) or set(item) != {'entry_id', 'anchor_id'}
                or any(not isinstance(item[k], str) or not item[k] for k in ('entry_id', 'anchor_id'))):
            raise ValueError('invalid_context_association')
        pairs.add((item['entry_id'], item['anchor_id']))
    return [dict(entry_id=e, anchor_id=a) for e, a in sorted(pairs)]


def context_item(*, role, file, snapshot_id, ast_binding, projection, scope, associations, proofs):
    """Canonical context identity excludes aggregated proofs and parent pairs."""
    identity = copy.deepcopy(dict(role=role, file=file, snapshot_id=snapshot_id,
                                 ast_binding=ast_binding, projection=projection, scope=scope))
    if (role not in {'function_signature', 'modifier_invocation', 'global_initializer', 'closing_delimiter_context'}
            or not isinstance(file, str) or not file or not isinstance(snapshot_id, str) or not snapshot_id
            or not isinstance(ast_binding, dict) or set(ast_binding) != {'ast_node_id', 'kind', 'start', 'end', 'compilation_id'}
            or type(ast_binding['ast_node_id']) is not int or not isinstance(ast_binding['kind'], str)
            or not isinstance(ast_binding['compilation_id'], str) or not ast_binding['compilation_id']
            or not isinstance(projection, dict) or set(projection) != {'start', 'end', 'quote_sha256'}
            or any(type(value) is not int for value in (ast_binding['start'], ast_binding['end'], projection['start'], projection['end']))
            or not 0 <= ast_binding['start'] < ast_binding['end']
            or not ast_binding['start'] <= projection['start'] < projection['end']
            or not isinstance(projection['quote_sha256'], str) or len(projection['quote_sha256']) != 64
            or not isinstance(scope, dict) or set(scope) != {'kind', 'ast_id'}
            or not isinstance(scope['kind'], str) or type(scope['ast_id']) is not int):
        raise ValueError('invalid_context_identity')
    # A verified initializer may append its immediately following semicolon;
    # source builders, rather than this schema helper, prove that one character.
    if projection['end'] > ast_binding['end'] + (1 if role == 'global_initializer' else 0):
        raise ValueError('context_projection_outside_raw_binding')
    parents = _associations(associations)
    allowed = {(a['entry_id'], a['anchor_id']) for a in parents}
    if not isinstance(proofs, list) or not proofs:
        raise ValueError('context_requires_association_scoped_proofs')
    normalized = {}
    justified = set()
    for proof in proofs:
        if not isinstance(proof, dict):
            raise ValueError('invalid_context_proof')
        proof = copy.deepcopy(proof)
        proof['associations'] = _associations(proof.get('associations'))
        if not {(a['entry_id'], a['anchor_id']) for a in proof['associations']} <= allowed:
            raise ValueError('proof_association_not_in_context')
        justified.update((a['entry_id'], a['anchor_id']) for a in proof['associations'])
        normalized[_canonical(proof)] = proof
    if justified != allowed:
        raise ValueError('context_association_missing_scoped_proof')
    return dict(id='context:' + _hash(identity), **identity, associations=parents,
        proofs=[normalized[k] for k in sorted(normalized)],
        parent_entry_ids=sorted({a['entry_id'] for a in parents}),
        parent_anchor_ids=sorted({a['anchor_id'] for a in parents}),
        context_only=True, static_vote=False, hypothesis_added=False)


def merge_context_items(items):
    """Deduplicate source-role identities without inventing parent cross pairs."""
    merged = {}
    for item in items:
        keys = ('role', 'file', 'snapshot_id', 'ast_binding', 'projection', 'scope', 'associations', 'proofs')
        rebuilt = context_item(**{k:item[k] for k in keys})
        if item != rebuilt:
            raise ValueError('noncanonical_context_item')
        ident = rebuilt['id']
        if ident in merged:
            previous = merged[ident]
            rebuilt = context_item(**{k:rebuilt[k] for k in keys if k not in {'associations', 'proofs'}},
                associations=previous['associations'] + rebuilt['associations'],
                proofs=previous['proofs'] + rebuilt['proofs'])
        merged[ident] = rebuilt
    return [merged[k] for k in sorted(merged)]


def build_scope_contexts(record, native, pool, atomic):
    """Return source-validated scope items and explicit unavailable diagnostics."""
    try:
        catalog = source_catalog(record, native)
        origins = selected_origins(record, native, pool, atomic, catalog)
    except (ValueError, TypeError, KeyError) as error:
        return dict(items=[], unavailable=[dict(reason=str(error), stage='source_pool_atomic_validation')])
    items, unavailable = [], []
    masked_files, brace_pairs = {}, {}
    for path, file in catalog['files'].items():
        masked_files[path] = _mask(file['source'], keep_string_bounds=True)
        brace_pairs[path] = _pairs(masked_files[path])
    for origin in origins:
        file = catalog['files'][origin['file']]
        context = file['context']
        function = context['nodes'].get(origin['function_ast_id'])
        ancestry = _ancestry(origin['ast_id'], context)
        if not function or function['kind'] != 'FunctionDefinition' or function['id'] not in ancestry:
            unavailable.append(dict(reason='unsupported_scope_context_owner', **origin))
            continue
        raw = context['raw'][function['id']]
        bodies = [n for n in _children(raw) if _node_kind(n) == 'Block']
        if 'nodeType' in raw and raw.get('body') not in bodies:
            bodies = []
        body = context['nodes'].get(bodies[0].get('id')) if len(bodies) == 1 else None
        masked = masked_files[origin['file']]
        if (not body or body.get('parent_id') != function['id']
                or not function['start'] < body['start'] < body['end'] <= function['end']
                or masked[body['start']] != '{' or masked[body['end']-1] != '}'
                or brace_pairs[origin['file']].get(body['start']) != body['end']):
            unavailable.append(dict(reason='concrete_compiler_bound_function_body_required', **origin))
            continue
        pairs = [dict(entry_id=origin['entry_id'], anchor_id=origin['anchor_id'])]
        proof = _proof(basis='ast_ancestor_scope_only', associations=pairs,
            origin_ast_id=origin['ast_id'], ancestry_ast_ids=ancestry[:ancestry.index(function['id'])+1],
            function_ast_id=function['id'], body_ast_id=body['id'],
            derivation='definition_start_through_verified_body_open_brace', body_open_brace=body['start'])
        items.append(_item('function_signature', origin['file'], file, function,
                           function['start'], body['start']+1, function, pairs, proof))
        modifiers = raw.get('modifiers') if 'nodeType' in raw else [n for n in _children(raw) if _node_kind(n) == 'ModifierInvocation']
        if not isinstance(modifiers, list):
            unavailable.append(dict(reason='modifier_invocation_order_unavailable', **origin))
            continue
        previous = function['start']
        for ordinal, invocation in enumerate(modifiers):
            normal = context['nodes'].get(invocation.get('id')) if isinstance(invocation, dict) else None
            if (not normal or normal['kind'] != 'ModifierInvocation' or normal.get('parent_id') != function['id']
                    or not previous <= normal['start'] < normal['end'] <= body['start']):
                unavailable.append(dict(reason='modifier_invocation_order_or_binding_invalid', ordinal=ordinal, **origin))
                break
            previous = normal['end']
            name = invocation.get('modifierName') if 'nodeType' in invocation else next(iter(_children(invocation)), None)
            attrs = _attrs(name) if isinstance(name, dict) else {}
            ref = attrs.get('referencedDeclaration')
            target = catalog['refs'].get((file['compilation_id'], ref)) if type(ref) is int else None
            overloaded = attrs.get('overloadedDeclarations', [])
            # Native legacyAST exports contain null overload placeholders even
            # for a fully resolved referencedDeclaration. They name no alternate
            # declaration; an actual distinct alternate remains diagnostic.
            if (not target or target[1]['kind'] != 'ModifierDefinition'
                    or not isinstance(overloaded, list) or any(i is not None and i != ref for i in overloaded)):
                unavailable.append(dict(reason='modifier_declaration_unresolved_or_ambiguous',
                    invocation_ast_id=normal['id'], ordinal=ordinal, **origin))
                continue
            declaration_file, declaration, declaration_raw = target
            placeholders = sorted(n['id'] for n, _ in _ast_walk(declaration_raw)
                                  if _node_kind(n) == 'PlaceholderStatement' and type(n.get('id')) is int)
            proof = _proof(basis='compiler_modifier_reference_scope_only', associations=pairs,
                origin_ast_id=origin['ast_id'], function_ast_id=function['id'], invocation_ast_id=normal['id'],
                ordinal=ordinal, declaration_ast_id=declaration['id'], declaration_file=declaration_file,
                declaration_snapshot_id=catalog['files'][declaration_file]['snapshot_id'],
                placeholder_ast_ids=placeholders, placeholder_count=len(placeholders),
                derivation='exact_ordered_modifier_invocation_range', modifier_execution_path_proven=False)
            items.append(_item('modifier_invocation', origin['file'], file, normal,
                               normal['start'], normal['end'], function, pairs, proof))
    for path, file in catalog['files'].items():
        context = file['context']
        masked = masked_files[path]
        pairs_by_opening = brace_pairs[path]
        spans = [s for s in atomic['spans'] if s['file'] == path and s['snapshot_id'] == file['snapshot_id']]
        by_origin = {}
        for span in spans:
            by_origin.setdefault(span['origin_node_id'], []).append(span)
        for block in context['nodes'].values():
            if block['kind'] not in {'Block', 'UncheckedBlock'}:
                continue
            start, end = block['start'], block['end']
            # UncheckedBlock's raw range begins at its keyword, so locate its
            # opening only when the compiler and source prefix agree exactly.
            opening = start
            if block['kind'] == 'UncheckedBlock':
                while opening < end and masked[opening] != '{':
                    opening += 1
                if masked[start:opening].strip() != 'unchecked':
                    continue
            if (opening >= end or masked[opening] != '{' or masked[end-1] != '}'
                    or pairs_by_opening.get(opening) != end):
                continue
            associated = [o for o in origins if o['file'] == path
                          and block['id'] in _ancestry(o['ast_id'], context)
                          and o['anchor_id'] in by_origin]
            if not associated:
                continue
            covered = [False] * (end-opening-2)
            witnesses = []
            for span in spans:
                a, b = max(opening+1, span['start']), min(end-1, span['end'])
                if a < b:
                    covered[a-opening-1:b-opening-1] = [True] * (b-a)
                    witnesses.append(span['id'])
            ignored = _structural_keywords(context, masked, opening+1, end-1)
            required = [pos for pos in range(opening+1, end-1)
                        if not masked[pos].isspace() and masked[pos] not in '{}' and pos not in ignored]
            if not required or any(not covered[pos-opening-1] for pos in required):
                continue
            owner = next((context['nodes'][ident] for ident in _ancestry(block['id'], context)
                          if context['nodes'][ident]['kind'] == 'FunctionDefinition'), None)
            if owner is None:
                continue
            for origin in associated:
                pairs = [dict(entry_id=origin['entry_id'], anchor_id=origin['anchor_id'])]
                proof = _proof(basis='complete_executable_tokens_in_unchanged_atomic_union', associations=pairs,
                    diagnostic_only=True, block_ast_id=block['id'], parent_ast_id=block.get('parent_id'),
                    function_ast_id=owner['id'], origin_ast_id=origin['ast_id'],
                    atomic_span_ids=sorted(set(witnesses)), derivation='verified_final_block_brace',
                    executable_token_character_count=len(required))
                items.append(_item('closing_delimiter_context', path, file, block, end-1, end, owner, pairs, proof))
    return dict(items=merge_context_items(items), unavailable=sorted(unavailable, key=_canonical))


def _ancestry(ident, context):
    result, seen = [], set()
    node = context['nodes'].get(ident)
    while node and node['id'] not in seen:
        seen.add(node['id'])
        result.append(node['id'])
        node = context['nodes'].get(node.get('parent_id'))
    return result


def _proof(**fields):
    return dict(id='context-proof:' + _hash(fields), **fields)


def _item(role, path, file, binding, start, end, scope, associations, proof):
    return context_item(role=role, file=path, snapshot_id=file['snapshot_id'],
        ast_binding=dict(ast_node_id=binding['id'], kind=binding['kind'], start=binding['start'],
                         end=binding['end'], compilation_id=file['compilation_id']),
        projection=dict(start=start, end=end, quote_sha256=hashlib.sha256(file['source'][start:end].encode('utf-8')).hexdigest()),
        scope=dict(kind=scope['kind'], ast_id=scope['id']), associations=associations, proofs=[proof])


def _structural_keywords(context, masked, start, end):
    """Ignore only compiler-bound nonexecuting else/unchecked wrapper tokens."""
    ignored = set()
    for ident, node in context['nodes'].items():
        if node['start'] < start or node['end'] > end:
            continue
        raw = context['raw'][ident]
        if node['kind'] == 'UncheckedBlock':
            opening = masked.find('{', node['start'], node['end'])
            if opening >= 0 and masked[node['start']:opening].strip() == 'unchecked':
                ignored.update(range(node['start'], opening))
        elif node['kind'] == 'IfStatement':
            children = _children(raw)
            true = raw.get('trueBody') if 'nodeType' in raw else (children[1] if len(children) > 1 else None)
            false = raw.get('falseBody') if 'nodeType' in raw else (children[2] if len(children) > 2 else None)
            true = context['nodes'].get(true.get('id')) if isinstance(true, dict) else None
            false = context['nodes'].get(false.get('id')) if isinstance(false, dict) else None
            if true and false and masked[true['end']:false['start']].strip() == 'else':
                ignored.update(range(true['end'], false['start']))
    return ignored
