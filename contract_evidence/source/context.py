"""Shared source evidence with conservative, explicitly scoped relationships.

This module performs source reconstruction, not execution or safety proofs. Source
coordinates are Python character offsets, paired with the original file snapshot.
Every declaration is catalogued in full; bindings decide what accompanies a
candidate. In particular, a library's documented assumptions are never promoted
to checks that its implementation has performed.
"""
from __future__ import annotations

import copy
import hashlib
import json
import posixpath
import re
from collections import defaultdict

from contract_evidence.source.program import build_program_index
from contract_evidence.source.source_index import (_mask, _pairs, _range_lines, _ast_walk, _attrs, _node_kind,
                           _call_configuration, _call_postfix_chain, _grouped_call_chain, _ungroup_expression)
from contract_evidence.source.control_scope import control_scopes
from contract_evidence.compiler.compiler_builtins import hash_builtin_role


_NAME = r'[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*'
_HEADER_WORDS = {'public', 'private', 'internal', 'external', 'pure', 'view',
                 'payable', 'constant', 'virtual', 'override', 'returns'}
_BUILTINS = {'require', 'assert', 'revert', 'if', 'for', 'while', 'return',
             'emit', 'new', 'delete', 'unchecked', 'assembly', 'mapping',
             'keccak256', 'sha256', 'ripemd160', 'ecrecover', 'addmod', 'mulmod',
             'blockhash', 'gasleft', 'selfdestruct', 'suicide', 'type'}
_LOW_LEVEL = {'call', 'delegatecall', 'staticcall', 'callcode', 'send', 'transfer'}


def _id(kind, *parts):
    encoded = json.dumps(parts, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    return kind + '-' + hashlib.sha256(encoded.encode()).hexdigest()[:24]


def _modifier(declaration):
    return declaration['kind'] in {'modifier', 'ModifierDefinition'}


def _compact(name):
    return re.sub(r'\s+', '', name)


def _split_top_level(text):
    """Split comma-separated source headers without splitting argument groups."""
    depth, start = 0, 0
    for offset, char in enumerate(text):
        if char in '([':
            depth += 1
        elif char in ')]':
            depth -= 1
        elif char == ',' and depth == 0:
            yield text[start:offset]
            start = offset + 1
    yield text[start:]


class _Builder:
    def __init__(self, aligned):
        self.aligned = aligned
        self.files = {}
        self.code = {}
        self.declarations = {}
        self.declaration_keys = {}
        self.contracts = {}
        self.imports = defaultdict(list)
        self.file_scaffolds = defaultdict(list)
        self.guards = {}
        self.guards_by_code = defaultdict(list)
        self.summaries = {}
        self.summary_by_code = {}
        self.relations = {}
        self.relations_by_code = defaultdict(set)
        self.state_codes = defaultdict(set)
        self.states_by_code = defaultdict(set)
        self.call_targets = defaultdict(set)
        self.callers = defaultdict(set)
        self.modifier_targets = defaultdict(set)
        self.modifier_users = defaultdict(set)
        self.modifier_arguments = defaultdict(list)
        self.local_gaps = defaultdict(list)
        self.contract_gaps = defaultdict(list)
        self.ancestor_cache = {}
        self.control_scopes = {}
        self.control_transfers = {}
        self._load_files()
        self._load_imports()
        for contract_id in self.contracts:
            self._ancestors(contract_id)
        self._build_guards()
        self._build_modifiers()
        self.states = self._state_declarations()
        self._build_calls()
        self.array_mutations = {key: self._array_mutations(dec) for key, dec in self.declarations.items()}
        self._build_states()
        self._build_summaries()

    def _load_files(self):
        raw_files = self.aligned.get('files')
        if not isinstance(raw_files, dict) or not raw_files:
            raise ValueError('aligned files must be a nonempty source mapping')
        for path, raw in sorted(raw_files.items()):
            if not isinstance(path, str) or not path or not isinstance(raw, dict):
                raise ValueError('each source file requires a path and source object')
            source, snapshot = raw.get('source'), raw.get('snapshot_id')
            if not isinstance(source, str) or snapshot != hashlib.sha256(source.encode()).hexdigest():
                raise ValueError('source snapshot mismatch for ' + path)
            index = raw.get('index')
            if index is None:
                index = build_program_index(source, snapshot)
            if index.get('source') != source or index.get('snapshot_id') != snapshot:
                raise ValueError('source index mismatch for ' + path)
            masked = _mask(source)
            self.files[path] = dict(source=source, snapshot_id=snapshot, index=index,
                                    masked=masked, braces=_pairs(masked),
                                    raw_ast={n.get('id'): n for n, _ in _ast_walk(index.get('compiler_ast', {}))},
                                    parens=_pairs(masked, '(', ')'), brackets=_pairs(masked, '[', ']'))
            for match in re.finditer(r'\b(contract|library|interface)\s+(\w+)([^;{]*)\{', masked):
                opening = match.end() - 1
                end = self.files[path]['braces'].get(opening)
                if end is None:
                    continue
                bases = []
                inheritance = re.search(r'\bis\b(.*)', match.group(3), re.S)
                if inheritance:
                    for part in _split_top_level(inheritance.group(1)):
                        name = re.match(r'\s*(' + _NAME + ')', part)
                        if name:
                            bases.append(_compact(name.group(1)))
                key = _id('contract', path, snapshot, match.start())
                self.contracts[key] = dict(id=key, name=match.group(2), kind=match.group(1),
                                           file=path, start=match.start(), body=opening, end=end, bases=bases)
            declarations = sorted(index['declarations'], key=lambda d: (d['start'], -d['end']))
            cursor = 0
            for declaration in declarations:
                start, end = declaration['start'], declaration['end']
                if not 0 <= start < end <= len(source):
                    raise ValueError('invalid declaration range in ' + path)
                if start < cursor:
                    enclosing = [d for d in self.declarations.values() if d['file'] == path
                                 and d['start'] <= start and end <= d['end']]
                    if not enclosing:
                        raise ValueError('overlapping declaration ranges in ' + path)
                    # The fallback index may mistake a function-typed parameter
                    # for a nested declaration. Keep the entire enclosing source
                    # and map its anchors without inventing a second function.
                    owner_dec = min(enclosing, key=lambda d: d['end'] - d['start'])
                    self.declaration_keys[(path, declaration['id'])] = owner_dec['code_id']
                    self.local_gaps[owner_dec['code_id']].append(dict(
                        kind='lexical_declaration_ambiguity',
                        detail='A nested lexical declaration was retained within its complete enclosing declaration; compiler binding remains unverified.',
                        source_refs=[self._ref(path, start, end, owner_dec['code_id'])]))
                    continue
                self._scaffold(path, cursor, start)
                owner = self._owner(path, start)
                code_id = self._code(path, start, end, kind='declaration',
                                     declaration_id=declaration['id'], name=declaration['name'],
                                     contract=self.contracts[owner]['name'] if owner else '',
                                     declaration_kind=declaration['kind'])
                dec = dict(declaration, file=path, code_id=code_id, owner=owner)
                self.declarations[code_id] = dec
                self.declaration_keys[(path, declaration['id'])] = code_id
                cursor = end
            self._scaffold(path, cursor, len(source))

    def _owner(self, path, offset):
        choices = [c for c in self.contracts.values()
                   if c['file'] == path and c['start'] <= offset < c['end']]
        return min(choices, key=lambda c: c['end'] - c['start'])['id'] if choices else None

    def _code(self, path, start, end, **metadata):
        file = self.files[path]
        key = _id('code', path, file['snapshot_id'], start, end)
        if key not in self.code:
            self.code[key] = dict(id=key, file=path, snapshot_id=file['snapshot_id'],
                                 start=start, end=end,
                                 lines=_range_lines(file['index']['line_starts'], start, end),
                                 text=file['source'][start:end], **metadata)
        return key

    def _scaffold(self, path, start, end):
        if start < end and self.files[path]['source'][start:end].strip():
            self.file_scaffolds[path].append(self._code(path, start, end, kind='source_scaffold'))

    def _ref(self, path, start, end, code_id=None):
        file = self.files[path]
        if code_id is None:
            covers = [c for c in self.code.values() if c['file'] == path and c['start'] <= start and end <= c['end']]
            code_id = min(covers, key=lambda c: c['end'] - c['start'])['id'] if covers else None
        return dict(code_id=code_id, file=path, snapshot_id=file['snapshot_id'], start=start, end=end,
                    lines=_range_lines(file['index']['line_starts'], start, end))

    def _body(self, dec):
        return self.files[dec['file']]['masked'].find('{', dec['start'], dec['end'])

    def _owns_anchor(self, dec, anchor):
        return self.declaration_keys.get((dec['file'], anchor['declaration_id'])) == dec['code_id']

    def _load_imports(self):
        normalized = defaultdict(list)
        for path in self.files:
            normalized[posixpath.normpath(path)].append(path)
        for path, file in self.files.items():
            for start in re.finditer(r'\bimport\b', file['masked']):
                end = file['masked'].find(';', start.end())
                if end < 0:
                    continue
                text = file['source'][start.start():end + 1]
                literal = re.search(r'(["\'])(.*?)\1', text, re.S)
                target = literal.group(2) if literal else None
                candidates = []
                if target is not None:
                    resolved_path = (posixpath.join(posixpath.dirname(path), target)
                                     if target.startswith('.') else target)
                    candidates = normalized.get(posixpath.normpath(resolved_path), [])
                aliases, namespace = {}, None
                named = re.search(r'\{([^}]*)\}', text)
                if named:
                    for part in named.group(1).split(','):
                        alias = re.fullmatch(r'\s*(\w+)(?:\s+as\s+(\w+))?\s*', part)
                        if alias:
                            aliases[alias.group(2) or alias.group(1)] = alias.group(1)
                namespace_match = re.search(r'\*\s+as\s+(\w+)', text)
                if not namespace_match and literal:
                    namespace_match = re.search(r'\bas\s+(\w+)', text[literal.end():])
                if namespace_match:
                    namespace = namespace_match.group(1)
                self.imports[path].append(dict(target=target, files=list(candidates), aliases=aliases,
                                               namespace=namespace, named=bool(named),
                                               source_ref=self._ref(path, start.start(), end + 1)))

    def _contracts_named(self, path, name):
        result = [c['id'] for c in self.contracts.values() if c['file'] == path and c['name'] == name]
        for imported in self.imports[path]:
            wanted = name
            if imported['namespace']:
                prefix = imported['namespace'] + '.'
                if not name.startswith(prefix):
                    continue
                wanted = name[len(prefix):]
            elif imported['named']:
                wanted = imported['aliases'].get(name)
                if wanted is None:
                    continue
            result.extend(c['id'] for c in self.contracts.values()
                          if c['file'] in imported['files'] and c['name'] == wanted)
        return sorted(set(result))

    def _ancestors(self, contract_id, active=()):
        if not contract_id:
            return []
        if contract_id in self.ancestor_cache:
            return self.ancestor_cache[contract_id]
        if contract_id in active:
            self.contract_gaps[contract_id].append(dict(kind='inheritance_cycle', detail='Inheritance contains a cycle.'))
            return []
        contract = self.contracts[contract_id]
        result = set()
        for base in contract['bases']:
            choices = self._contracts_named(contract['file'], base)
            if len(choices) != 1:
                self.contract_gaps[contract_id].append(dict(
                    kind='ambiguous_inheritance' if choices else 'unresolved_inheritance',
                    detail='Base ' + base + ' has ' + str(len(choices)) + ' source definitions; no linearization is assumed.',
                    source_refs=[self._ref(contract['file'], contract['start'], contract['body'] + 1)]))
            for target in choices:
                result.add(target)
                result.update(self._ancestors(target, (*active, contract_id)))
        result.discard(contract_id)
        self.ancestor_cache[contract_id] = sorted(result)
        return self.ancestor_cache[contract_id]

    def _named_declarations(self, dec, name, modifiers=False, contracts=None):
        allowed = contracts
        if allowed is None:
            local = [key for key, other in self.declarations.items()
                     if other['owner'] == dec['owner'] and other['file'] == dec['file']
                     and other['name'] == name and _modifier(other) == modifiers]
            if local:
                return sorted(local)
            allowed = self._ancestors(dec['owner'])
        return sorted(key for key, other in self.declarations.items()
                      if other['owner'] in allowed and other['name'] == name and _modifier(other) == modifiers)

    def _block_path(self, path, start, end):
        file = self.files[path]
        return [_id('block', path, file['snapshot_id'], b['start'], b['end'])
                for b in file['index']['blocks'] if b['start'] <= start and end <= b['end']]

    def _control_scopes(self, dec):
        file = self.files[dec['file']]
        parsed = control_scopes(file['masked'], self._body(dec) + 1, dec['end'] - 1)
        frames = []
        for scope in parsed['scopes']:
            frames.append(dict(scope, guard_id=_id('guard', dec['code_id'], scope['kind'],
                                                   scope['guard_start'], scope['guard_end']),
                               id=_id('control', dec['file'], scope['guard_start'],
                                      scope['body_end'], scope['branch'])))
        self.control_scopes[dec['code_id']] = frames
        self.control_transfers[dec['code_id']] = parsed['transfers']
        for gap in parsed['gaps']:
            self.local_gaps[dec['code_id']].append(dict(kind='unresolved_control_flow',
                detail='Statement control structure is not represented; path applicability is unknown.',
                source_refs=[self._ref(dec['file'], gap['start'], gap['end'], dec['code_id'])]))
        return [(f['body_start'], f['body_end'], f['id']) for f in frames]

    def _guard(self, dec, kind, start, end, controls):
        code_id, path = dec['code_id'], dec['file']
        key = _id('guard', code_id, kind, start, end)
        blocks = self._block_path(path, start, end)
        control_path = [key for a, b, key in controls if a <= start and end <= b]
        relations = []
        for candidate in self.aligned.get('candidates', []):
            if candidate.get('file') != path:
                continue
            ids = set(candidate.get('anchor_ids', []))
            for anchor in self.files[path]['index']['anchors']:
                if anchor['id'] not in ids:
                    continue
                same = self._owns_anchor(dec, anchor)
                anchor_controls = [key for a, b, key in controls if a <= anchor['start'] and anchor['end'] <= b]
                contains = (set(blocks) <= set(self._block_path(path, anchor['start'], anchor['end']))
                            and set(control_path) <= set(anchor_controls))
                relations.append(dict(candidate_id=candidate['id'], anchor_id=anchor['id'],
                                      source_order=('before' if end <= anchor['start'] else
                                                    'after' if anchor['end'] <= start else 'overlaps') if same else 'different_declaration',
                                      scope_relation=('encloses_risk_syntax' if contains else 'different_branch_or_scope')
                                      if same else 'requires_call_or_modifier_path'))
        self.guards[key] = dict(id=key, kind=kind, code_id=code_id,
                               source_refs=[self._ref(path, start, end, code_id)],
                               scope=dict(declaration_id=dec['id'], code_id=code_id,
                                          block_path=blocks, control_path=control_path),
                               applicability='not_proven', status='observed_syntactic_constraint',
                               candidate_relations=relations)
        self.guards_by_code[code_id].append(key)

    def _build_guards(self):
        for dec in self.declarations.values():
            file, body = self.files[dec['file']], self._body(dec)
            if body < 0:
                continue
            controls = self._control_scopes(dec)
            for match in re.finditer(r'\b(require|assert|if|while|for)\s*\(', file['masked'][body + 1:dec['end']]):
                start, opening = body + 1 + match.start(), body + match.end()
                end = file['parens'].get(opening)
                if end is not None:
                    self._guard(dec, match.group(1), start, end, controls)
            for match in re.finditer(r'\brevert\b[^;{}]*;', file['masked'][body + 1:dec['end']]):
                self._guard(dec, 'revert', body + 1 + match.start(), body + 1 + match.end(), controls)
            for transfer in self.control_transfers[dec['code_id']]:
                self._guard(dec, transfer['kind'], transfer['start'], transfer['end'], controls)

    def _modifier_segments(self, code_id):
        dec = self.declarations[code_id]
        file, body = self.files[dec['file']], self._body(dec)
        placeholders = list(re.finditer(r'\b_\s*;', file['masked'][body + 1:dec['end'] - 1]))
        offsets = [body + 1 + p.start() for p in placeholders]
        segments, start = [], body + 1
        for position, placeholder in enumerate(placeholders):
            end = body + 1 + placeholder.start()
            phase = 'before_placeholder' if position == 0 else 'between_placeholders'
            segments.append(dict(phase=phase, source_ref=self._ref(dec['file'], start, end, code_id)))
            start = body + 1 + placeholder.end()
        segments.append(dict(phase='after_placeholder' if placeholders else 'body_without_placeholder',
                             source_ref=self._ref(dec['file'], start, dec['end'] - 1, code_id)))
        return dict(code_id=code_id, placeholder_offsets=offsets, segments=segments,
                    parameters=self._declaration_parameters(dec),
                    continuation_status='source_structure_only; placeholder reachability and repetition are not proven')

    def _declaration_parameters(self, dec):
        file = self.files[dec['file']]
        body = self._body(dec)
        opening = file['masked'].find('(', dec['start'], body if body >= 0 else dec['end'])
        closing = file['parens'].get(opening)
        parameters = self._argument_refs(dec, opening + 1, closing - 1) if closing is not None else []
        for ref in parameters:
            nodes = [n for n in file['index']['ast_nodes'] if n['kind'] == 'VariableDeclaration'
                     and ref['start'] <= n['start'] and n['end'] <= ref['end']]
            ref['ast_id'] = nodes[0]['id'] if len(nodes) == 1 else None
            if nodes:
                ref['name'] = nodes[0]['name']
            else:
                named = re.fullmatch(r'.+\s+([A-Za-z_$][\w$]*)', file['masked'][ref['start']:ref['end']], re.S)
                # A qualified type alone (D.E), or a location keyword, is not
                # a named parameter. Do not manufacture a formal symbol.
                ref['name'] = (named.group(1) if named and named.group(1) not in
                               {'payable', 'storage', 'memory', 'calldata'} else '')
        return parameters

    def _same_unit(self, left, right):
        a, b = [self.files[p]['index'].get('compiler_ast') or {} for p in (left, right)]
        unit = a.get('provenance', {}).get('compilation_id')
        return (unit == b.get('provenance', {}).get('compilation_id') if unit is not None else left == right)

    def _call_details(self, dec, start, end):
        """Source-bound call arguments and compiler target; not runtime dispatch."""
        file = self.files[dec['file']]
        nodes = {n['id']: n for n in file['index']['ast_nodes']}
        calls = [n for n in nodes.values() if n['kind'] == 'FunctionCall'
                 and n['start'] <= start and n['end'] == end]
        call = max(calls, key=lambda n: n['start']) if calls else None
        if call is not None:
            raw = file['raw_ast'][call['id']]
            children = raw.get('children', [])
            expression = raw.get('expression', children[0] if children else {})
            callee = _ungroup_expression(expression)
            reference = _attrs(callee).get('referencedDeclaration')
            target = next((other['raw_ast'][reference] for path, other in self.files.items()
                           if reference in other['raw_ast'] and self._same_unit(dec['file'], path)), None)
            choices = [key for key, target in self.declarations.items()
                       if type(reference) is int and target.get('ast_id') == reference
                       and not _modifier(target) and self._same_unit(dec['file'], target['file'])]
            def ref(node):
                located = nodes.get(node.get('id'))
                return self._ref(dec['file'], located['start'], located['end'], dec['code_id']) if (
                    located and call['start'] <= located['start'] < located['end'] <= call['end']) else None
            actuals = raw.get('arguments', children[1:])
            argument_ids = [argument.get('id') for argument in actuals]
            arguments = [ref(argument) for argument in actuals]
            receiver = (callee.get('expression', (callee.get('children') or [{}])[0])
                        if _node_kind(callee) == 'MemberAccess' else {})
            names = _attrs(raw).get('names', [])
            # Legacy solc emits [null] for positional calls, regardless of arity.
            # It is not an explicit argument name and is not a modern AST sentinel.
            legacy_call = ('nodeType' not in raw and raw.get('name') == 'FunctionCall'
                           and 'arguments' not in raw and 'expression' not in raw)
            legacy_positional = legacy_call and names == [None]
            names = [] if legacy_positional else names
            callee_node = nodes.get(expression.get('id'), {})
            exact_call = (callee_node.get('start') == call['start']
                          and callee_node['start'] <= start < callee_node['end']
                          and all(type(identifier) is int for identifier in argument_ids)
                          and len(set(argument_ids)) == len(argument_ids))
            basis = 'compiler_ast'
            # Older ASTs can locate a call without exporting callee references.
            # Preserve its exact source syntax as lexical evidence, without
            # granting the absent compiler target or repairing contradictory ASTs.
            if (legacy_call and _node_kind(expression) == 'Identifier' and exact_call
                    and 'referencedDeclaration' not in _attrs(callee)
                    and isinstance(names, list) and all(argument is not None for argument in arguments)
                    and (not names or len(names) == len(arguments)
                         and all(isinstance(name, str) and name for name in names)
                         and len(set(names)) == len(names))):
                spans = [(callee_node['start'], callee_node['end']),
                         *[(argument['start'], argument['end']) for argument in arguments]]
                gaps = [re.sub(r'\s+', '', file['masked'][left[1]:right[0]])
                        for left, right in zip(spans, spans[1:])]
                gaps.append(re.sub(r'\s+', '', file['masked'][spans[-1][1]:call['end']]))
                expected = (['({' + names[0] + ':', *[',' + name + ':' for name in names[1:]], '})']
                            if names else ['(', *[','] * (len(arguments) - 1), ')']
                            if arguments else ['()'])
                if (file['masked'][spans[0][0]:spans[0][1]] == _attrs(callee).get('name', _attrs(callee).get('value'))
                        and all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
                        and gaps == expected):
                    basis = 'lexical_declaration'
            return dict(targets=choices, basis=basis, arguments=arguments, start=call['start'],
                        argument_names=names, receiver=ref(receiver), exact_call=exact_call,
                        configuration_only=_call_configuration(raw),
                        builtin_role=hash_builtin_role(callee, target, index=file['index']))
        opening = file['masked'].find('(', start, end)
        close = file['parens'].get(opening)
        return dict(targets=None, basis='lexical_declaration', start=start,
                    arguments=self._argument_refs(dec, opening + 1, close - 1)
                    if opening >= 0 and close == end else [], argument_names=[], receiver=None)

    def _argument_refs(self, dec, start, end):
        # Delimiters inside literals must stay masked, but their token bounds
        # cannot become whitespace: trimming would truncate or erase arguments.
        masked = _mask(self.files[dec['file']]['source'][start:end], keep_string_bounds=True)
        if start >= end or not masked.strip():
            return []
        refs, cursor = [], start
        for part in _split_top_level(masked):
            left = cursor + len(part) - len(part.lstrip())
            right = cursor + len(part.rstrip())
            if left < right:
                refs.append(self._ref(dec['file'], left, right, dec['code_id']))
            cursor += len(part) + 1
        return refs

    def _ast_modifier_choices(self, dec, start):
        index = self.files[dec['file']]['index']
        relations = [r for r in index.get('declaration_relations', [])
                     if r['kind'] == 'modifier_application' and r['start'] == start
                     and r['source_declaration_id'] == dec['id'] and
                     r.get('basis') in {'ast_referenced_declaration', 'unresolved_ast_reference'}]
        if len(relations) != 1 or type(relations[0].get('referenced_declaration')) is not int:
            return None
        reference = relations[0]['referenced_declaration']
        unit = (index.get('compiler_ast') or {}).get('provenance', {}).get('compilation_id')
        choices = []
        for key, target in self.declarations.items():
            other = self.files[target['file']]['index']
            other_unit = (other.get('compiler_ast') or {}).get('provenance', {}).get('compilation_id')
            same_unit = unit == other_unit if unit is not None else target['file'] == dec['file']
            if same_unit and _modifier(target) and target.get('ast_id') == reference:
                choices.append(key)
        return choices

    def _build_modifiers(self):
        for dec in self.declarations.values():
            if _modifier(dec):
                continue
            file, body = self.files[dec['file']], self._body(dec)
            opening = file['masked'].find('(', dec['start'], dec['end'])
            parameter_end = file['parens'].get(opening)
            if body < 0 or parameter_end is None:
                continue
            cursor, applications = parameter_end, []
            for token in re.finditer(_NAME, file['masked'][parameter_end:body]):
                start, end = parameter_end + token.start(), parameter_end + token.end()
                if start < cursor:
                    continue
                name = _compact(token.group())
                after = end
                while after < body and file['masked'][after].isspace():
                    after += 1
                cursor = file['parens'].get(after, after)
                if name in _HEADER_WORDS:
                    continue
                choices = self._named_declarations(dec, name, modifiers=True)
                if '.' in name:
                    qualifier, member = name.rsplit('.', 1)
                    allowed = set(self._ancestors(dec['owner'])) | {dec['owner']}
                    owners = [c for c in self._contracts_named(dec['file'], qualifier) if c in allowed]
                    choices = self._named_declarations(dec, member, modifiers=True, contracts=owners)
                ast_choices = self._ast_modifier_choices(dec, start)
                if ast_choices is not None:
                    choices = ast_choices
                key = _id('guard', dec['code_id'], 'modifier_application', start)
                resolution = ('ambiguous' if len(choices) > 1 else
                              'resolved' if choices and ast_choices is not None else
                              'lexical_candidate' if choices else 'unresolved')
                guard = dict(id=key, kind='modifier_application', name=name, code_id=dec['code_id'],
                             source_refs=[self._ref(dec['file'], start, cursor if cursor > after else end, dec['code_id'])],
                             application_order=len(applications), resolution=resolution,
                             alternatives=[self._modifier_segments(code) for code in choices],
                             arguments=self._argument_refs(dec, after + 1, file['parens'][after] - 1)
                             if after in file['parens'] else [],
                             binding_basis='compiler_ast' if ast_choices is not None else 'lexical_declaration',
                             applicability='not_proven', status='observed_modifier_application',
                             ordering='First listed wraps later modifiers; each reached underscore invokes the continuation.',
                             continuation_guard_id=None, continuation_code_id=None)
                self.guards[key] = guard
                self.guards_by_code[dec['code_id']].append(key)
                self.modifier_targets[dec['code_id']].update(choices)
                for target in choices:
                    self.modifier_users[target].add(dec['code_id'])
                if after in file['parens']:
                    self.modifier_arguments[dec['code_id']].append((after + 1, file['parens'][after] - 1))
                applications.append(key)
                if len(choices) != 1:
                    self.local_gaps[dec['code_id']].append(dict(
                        kind='ambiguous_modifier' if choices else 'unresolved_modifier',
                        detail='Modifier ' + name + ' has ' + str(len(choices)) + ' eligible definitions; protection is not established.',
                        source_refs=guard['source_refs'], guard_id=key))
                for target in choices:
                    if not self._modifier_segments(target)['placeholder_offsets']:
                        self.local_gaps[dec['code_id']].append(dict(kind='modifier_without_placeholder',
                            detail='No underscore continuation was recognized in modifier ' + name + '.',
                            source_refs=[self._ref(self.declarations[target]['file'],
                                                  self.declarations[target]['start'], self.declarations[target]['end'], target)]))
            for position, key in enumerate(applications):
                if position + 1 < len(applications):
                    self.guards[key]['continuation_guard_id'] = applications[position + 1]
                else:
                    self.guards[key]['continuation_code_id'] = dec['code_id']

    def _using_libraries(self, dec):
        result = set()
        for owner in [dec['owner'], *self._ancestors(dec['owner'])]:
            if owner is None:
                continue
            contract = self.contracts[owner]
            text = self.files[contract['file']]['masked'][contract['body']:contract['end']]
            for match in re.finditer(r'\busing\s+(' + _NAME + r')\s+for\b', text):
                result.update(c for c in self._contracts_named(contract['file'], _compact(match.group(1)))
                              if self.contracts[c]['kind'] == 'library')
        return sorted(result)

    def _variable_name(self, dec, name):
        """Reject lexical function/library binding when a value shadows it."""
        text = self.files[dec['file']]['masked'][dec['start']:dec['end']]
        typed = re.search(r'\b(?:u?int\d*|address|bool|bytes\d*|string|[A-Z][\w$]*)'
                          r'(?:\s*\[[^\]]*\])*\s+(?:(?:memory|storage|calldata|payable)\s+)*'
                          + re.escape(name) + r'\b', text)
        function_pointer = re.search(r'\bfunction\s*\([^)]*\)\s*'
            r'(?:(?:internal|external|pure|view|payable)\s+)*(?:returns\s*\([^)]*\)\s*)?'
            + re.escape(name) + r'\b', text)
        owners = {dec['owner'], *self._ancestors(dec['owner'])}
        return bool(typed or function_pointer or any(s['name'] == name and s['owner'] in owners
                                                     for s in self.states.values()))

    def _receiver_binding_scope(self, dec, declaration_position):
        """Return the syntactic scope of a value binding, or skip type-only names.

        The boolean marks whether the scope was recognized. Unknown scopes keep
        a possible shadowing binding active conservatively rather than falling
        back to an address-typed outer variable.
        """
        file, body = self.files[dec['file']], self._body(dec)
        masked = file['masked']
        enclosing = [(a, b) for a, b in file['parens'].items() if a < declaration_position < b]
        parenthesis = min(enclosing, key=lambda pair: pair[1] - pair[0]) if enclosing else None
        if declaration_position < body:
            parameter_start = masked.find('(', dec['start'], body)
            parameter_end = file['parens'].get(parameter_start, body)
            groups = {parameter_start}
            for match in re.finditer(r'\breturns\s*\(', masked[parameter_end:body]):
                groups.add(parameter_end + match.end() - 1)
            # A name inside function(address name) is part of a function type,
            # not a parameter of the containing function.
            if parenthesis is None or parenthesis[0] not in groups:
                return None
            return dec['start'], dec['end'], True
        if parenthesis is not None:
            opening, close = parenthesis
            prefix = masked[body + 1:opening]
            if re.search(r'\bfunction\s*$', prefix):
                return None
            if re.search(r'\b(?:for|returns|catch(?:\s+\w+)?)\s*$', prefix):
                cursor = close
                while cursor < dec['end'] and masked[cursor].isspace():
                    cursor += 1
                if cursor in file['braces']:
                    return opening, file['braces'][cursor], True
                if re.search(r'\bfor\s*$', prefix) and not re.match(r'(?:if|for|while|do|try)\b', masked[cursor:]):
                    end = masked.find(';', cursor, dec['end'])
                    if end >= 0:
                        return opening, end + 1, True
                return dec['start'], dec['end'], False
        scopes = [(a, b) for a, b in file['braces'].items()
                  if body <= a < declaration_position < b <= dec['end']]
        scopes.extend((a, b) for a, b, _ in self._control_scopes(dec)
                      if a <= declaration_position < b)
        if not scopes:
            return dec['start'], dec['end'], False
        start, end = min(scopes, key=lambda pair: pair[1] - pair[0])
        return start, end, True

    def _address_receiver(self, dec, receiver, position):
        """Recognize address syntax without guessing that every .call is built in."""
        receiver = _compact(receiver)
        while receiver.startswith('(') and _pairs(receiver, '(', ')').get(0) == len(receiver):
            receiver = receiver[1:-1]
        if receiver in {'msg.sender', 'tx.origin'}:
            return None if self._variable_name(dec, receiver.split('.')[0]) else 'builtin_address'
        cast = re.match(r'(?:address|payable)\s*\(', receiver)
        if cast and _pairs(receiver, '(', ')').get(cast.end() - 1) == len(receiver):
            return 'explicit_address_cast'
        if not re.fullmatch(r'[A-Za-z_$][\w$]*', receiver):
            return None
        # A closer local/parameter declaration overrides a state declaration,
        # including a contract-typed value whose method happens to be `call`.
        pattern = (r'\b([A-Za-z_$][\w$]*)\s+(?:(?:payable|memory|storage|calldata)\s+)*'
                   + re.escape(receiver) + r'\b')
        text = self.files[dec['file']]['masked'][dec['start']:position]
        declarations = []
        for match in re.finditer(pattern, text):
            if match.group(1) in _BUILTINS | _HEADER_WORDS | {'else', 'throw'}:
                continue
            scope = self._receiver_binding_scope(dec, dec['start'] + match.start())
            if scope is not None and scope[0] <= position < scope[1]:
                declarations.append((scope, match.group(1)))
        if declarations:
            if any(not scope[2] for scope, _ in declarations):
                return None
            depth = min(scope[1] - scope[0] for scope, _ in declarations)
            nearest = [kind for scope, kind in declarations if scope[1] - scope[0] == depth]
            return 'address_declaration' if nearest == ['address'] else None
        owners = {dec['owner'], *self._ancestors(dec['owner'])}
        states = [s for s in self.states.values() if s['name'] == receiver and s['owner'] in owners]
        own = [s for s in states if s['owner'] == dec['owner']]
        states = own or states
        if len(states) == 1:
            ref = states[0]['source_ref']
            declaration = self.files[ref['file']]['masked'][ref['start']:ref['end']]
            if re.match(r'\s*address\s+(?:(?:payable|public|private|internal|constant|immutable)\s+)*'
                        + re.escape(receiver) + r'\b', declaration):
                return 'address_state_declaration'
        return None

    def _external_boundary(self, dec, name, start):
        parts = _compact(name).split('.')
        operation_index = next((i for i, part in enumerate(parts) if part in _LOW_LEVEL
                                and all(p in {'value', 'gas'} for p in parts[i + 1:])), None)
        if operation_index is None:
            return None
        file = self.files[dec['file']]
        if operation_index:
            receiver, receiver_start = '.'.join(parts[:operation_index]), start
        else:
            dot = start - 1
            while dot >= dec['start'] and file['masked'][dot].isspace():
                dot -= 1
            if dot < dec['start'] or file['masked'][dot] != '.':
                return None
            cursor = dot - 1
            inverse = {end - 1: opening for opening, end in {**file['parens'], **file['brackets']}.items()}
            while cursor >= dec['start']:
                char = file['masked'][cursor]
                if cursor in inverse:
                    cursor = inverse[cursor] - 1
                    while cursor >= dec['start'] and file['masked'][cursor].isspace():
                        cursor -= 1
                elif char.isalnum() or char in '_$.':
                    cursor -= 1
                else:
                    break
            receiver_start = cursor + 1
            receiver = file['masked'][receiver_start:dot]
        basis = self._address_receiver(dec, receiver, receiver_start)
        if basis is None:
            return None
        operation = parts[operation_index]
        return receiver_start, dict(operation=operation, receiver_basis=basis, outcome='unknown',
            failure_reporting='revert_on_failure' if operation == 'transfer' else 'success_flag',
            execution_context=('caller_context' if operation in {'delegatecall', 'callcode'} else
                               'static_context' if operation == 'staticcall' else 'callee_context'),
            callee_source_needed_for=['callee_specific_checks', 'callee_specific_effects'])

    def _call_end(self, file, name, delimiter):
        """Consume complete modern options and legacy call.value/gas chains."""
        masked, cursor = file['masked'], delimiter
        parts = _compact(name).split('.')
        low_level = any(part in _LOW_LEVEL for part in parts)
        if low_level:
            return _call_postfix_chain(masked, file['parens'], file['braces'], cursor, len(masked),
                                       configuration=parts[-1] in {'value', 'gas'})
        if cursor in file['braces']:
            cursor = file['braces'][cursor]
            while cursor < len(masked) and masked[cursor].isspace():
                cursor += 1
        if cursor not in file['parens']:
            return None
        return file['parens'][cursor], True, False

    def _call(self, dec, name, start, end, *, invoked=True, expression_start=None):
        compact = _compact(name)
        prefix = self.files[dec['file']]['masked'][dec['start']:start]
        if re.search(r'\b(?:emit|revert)\s*$', prefix):
            return
        if (compact in _BUILTINS - {'blockhash'} or compact.startswith('abi.') or
                re.fullmatch(r'(?:u?int\d*|bytes\d*|address|bool|string|payable)', compact)):
            return
        boundary = self._external_boundary(dec, name, start)
        details = self._call_details(dec, expression_start if expression_start is not None else
                                     boundary[0] if boundary is not None else start, end)
        if details.get('builtin_role') or details.get('configuration_only'):
            return
        if not invoked:
            boundary = None
        if boundary is not None:
            start, boundary = boundary
            if expression_start is not None:
                start = expression_start
        choices, dynamic = [], False
        expression_receiver = prefix.rstrip().endswith('.')
        variable_call = '.' not in compact and self._variable_name(dec, compact)
        if boundary is not None:
            pass
        elif expression_receiver or variable_call:
            dynamic = True
            if expression_receiver:
                compact = '<expression>.' + compact
        elif '.' not in compact:
            choices = self._named_declarations(dec, compact)
            if not choices and self._contracts_named(dec['file'], compact):
                # A contract conversion alone is not an invocation of its body.
                return
        else:
            qualifier, member = compact.rsplit('.', 1)
            if qualifier == 'super':
                choices = self._named_declarations(dec, member, contracts=self._ancestors(dec['owner']))
            elif qualifier == 'this':
                choices = self._named_declarations(dec, member)
                dynamic = True
            else:
                owners = self._contracts_named(dec['file'], qualifier)
                if self._variable_name(dec, qualifier.split('.')[0]):
                    owners = []
                    dynamic = True
                permitted = {dec['owner'], *self._ancestors(dec['owner'])}
                static = [c for c in owners if self.contracts[c]['kind'] == 'library' or c in permitted]
                choices = self._named_declarations(dec, member, contracts=static)
                if not choices:
                    choices = self._named_declarations(dec, member, contracts=self._using_libraries(dec))
                    dynamic = True
            if any(part in _LOW_LEVEL for part in compact.split('.')[1:]):
                dynamic = True
        if boundary is None:
            start = details['start']
        if boundary is None and details['targets']:
            choices = details['targets']
            if all(self.contracts.get(self.declarations[t]['owner'], {}).get('kind') == 'library' for t in choices):
                dynamic = False
        resolution = ('external_boundary' if boundary is not None else
                      'dynamic' if dynamic else 'ambiguous' if len(choices) > 1
                      else 'resolved' if choices and details['targets'] else
                      'lexical_candidate' if choices else 'unresolved')
        key = _id('relation', dec['code_id'], 'call', start, end)
        refs = [self._ref(dec['file'], start, end, dec['code_id'])]
        self.relations[key] = dict(id=key, kind='call_dependency', source_code_id=dec['code_id'],
                                   target_code_ids=choices, source_refs=refs, resolution=resolution,
                                   status='possible_dependency', name=compact,
                                   unknowns=['Lexical call matching does not prove execution, argument binding, or runtime dispatch.'])
        bindings = []
        for target in choices:
            parameters = self._declaration_parameters(self.declarations[target])
            arguments = list(details['arguments'])
            names = details['argument_names']
            implicit = (details['targets'] and details['receiver'] and len(parameters) == len(arguments) + 1
                        and self.contracts.get(self.declarations[target]['owner'], {}).get('kind') == 'library')
            explicit = parameters[1:] if implicit else parameters
            valid = (isinstance(names, list) and len(explicit) == len(arguments)
                     and all(argument is not None for argument in arguments))
            if details['basis'] == 'compiler_ast':
                declaration = self.declarations[target]
                raw = self.files[declaration['file']]['raw_ast'].get(declaration.get('ast_id'), {})
                formal_list = raw.get('parameters') or next((child for child in raw.get('children', [])
                    if _node_kind(child) == 'ParameterList'), {})
                formals = formal_list.get('parameters', formal_list.get('children', []))
                parameter_ids = [parameter.get('ast_id') for parameter in parameters]
                valid = (valid and details['exact_call'] and target in details['targets']
                         and all(type(identifier) is int for identifier in parameter_ids)
                         and len(set(parameter_ids)) == len(parameter_ids)
                         and parameter_ids == [formal.get('id') for formal in formals])
            if names and valid:
                valid = (len(names) == len(arguments) and all(isinstance(name, str) and name for name in names)
                         and len(set(names)) == len(names)
                         and set(names) == {parameter.get('name') for parameter in explicit})
            if names and valid:
                mapping = dict(zip(names, arguments))
                arguments = [mapping[parameter['name']] for parameter in explicit]
            if not valid:
                arguments = []
            elif implicit:
                arguments.insert(0, details['receiver'])
            bindings.append(dict(code_id=target, parameters=parameters, arguments=arguments))
        self.relations[key].update(argument_alternatives=bindings, binding_basis=details['basis'])
        if boundary is not None:
            self.relations[key].update(status='observed_external_call', external_boundary=boundary,
                assumptions=[dict(kind='untrusted_callee', status='conservative_analysis_assumption',
                    detail='Unknown callee code may fail or attempt callbacks within the call gas and execution context; reachability, actual effects and exploitability are not established.')],
                unknowns=['Actual call outcome, gas availability and callee-specific behavior are unknown.'])
        self.relations_by_code[dec['code_id']].add(key)
        self.call_targets[dec['code_id']].update(choices)
        for target in choices:
            self.callers[target].add(dec['code_id'])
            self.relations_by_code[target].add(key)
        if resolution in {'dynamic', 'ambiguous', 'unresolved'}:
            self.local_gaps[dec['code_id']].append(dict(
                kind='dynamic_dispatch' if dynamic else 'ambiguous_call' if choices else 'unresolved_call',
                detail='Runtime target or overload of ' + compact + ' is not established from the supplied source.',
                relevance='callee_specific_behavior', source_refs=refs, state_relation_id=key))
        return key

    def _build_calls(self):
        for dec in self.declarations.values():
            file, body = self.files[dec['file']], self._body(dec)
            if body < 0:
                continue
            covered, boundary_chains = [], []
            ranges = [(body + 1, dec['end']), *self.modifier_arguments[dec['code_id']]]
            for range_start, range_end in ranges:
                for match in re.finditer(r'\b(' + _NAME + r')\s*(?=[({])', file['masked'][range_start:range_end]):
                    start, opening = range_start + match.start(), range_start + match.end()
                    name = _compact(match.group(1))
                    prefix = file['masked'][range_start:start].rstrip()
                    if file['masked'][opening] == '{' and '.' not in name and not prefix.endswith('.'):
                        continue
                    if name in {'value', 'gas'} and prefix.endswith('.') and any(a < start < b for a, b in boundary_chains):
                        continue
                    extent = self._call_end(file, name, opening)
                    if extent is None:
                        continue
                    end, invoked, configuration = extent
                    expression_start, end, invoked = _grouped_call_chain(
                        file['masked'], file['parens'], file['braces'], start, end, range_end, invoked, configuration)
                    key = self._call(dec, match.group(1), start, end, invoked=invoked,
                                     expression_start=expression_start if expression_start != start else None)
                    if key is not None:
                        ref = self.relations[key]['source_refs'][0]
                        covered.append((ref['start'], ref['end']))
                        if self.relations[key].get('external_boundary'):
                            boundary_chains.append((ref['start'], ref['end']))
            # Modern call options use {...} before parentheses and need the
            # index's full call span. This also preserves legacy call.value.
            for anchor in file['index']['anchors']:
                if (self._owns_anchor(dec, anchor) and anchor['kind'] == 'external_call'
                        and not any(a <= anchor['start'] and anchor['end'] <= b for a, b in covered)):
                    text = file['masked'][anchor['start']:anchor['end']]
                    names = next((match for match in re.finditer(r'\b(' + _NAME + r')', text)
                                  if any(part in _LOW_LEVEL for part in _compact(match.group(1)).split('.'))), None)
                    names = names or re.search(r'(' + _NAME + r')\s*(?:[({])', text)
                    name_start = anchor['start'] + names.start(1) if names else anchor['start']
                    self._call(dec, names.group(1) if names else 'unknown.external_call', name_start, anchor['end'],
                               expression_start=anchor['start'])

    def _state_declarations(self):
        result = {}
        for contract in self.contracts.values():
            path, start = contract['file'], contract['body'] + 1
            file, cursor = self.files[path], start
            while cursor < contract['end'] - 1:
                if file['masked'][cursor] == '{':
                    cursor = file['braces'].get(cursor, cursor + 1)
                    start = cursor
                    continue
                if file['masked'][cursor] != ';':
                    cursor += 1
                    continue
                end = cursor + 1
                statement = file['masked'][start:cursor].strip()
                leading = len(file['masked'][start:cursor]) - len(file['masked'][start:cursor].lstrip())
                actual_start = start + leading
                start, cursor = end, end
                if not statement or re.match(r'(?:event|error|using|import|pragma|function|modifier|constructor|struct|enum|type)\b', statement):
                    continue
                before_assignment = re.split(r'(?<![<>=!])=(?![=>])', statement, maxsplit=1)[0]
                names = list(re.finditer(r'\b[A-Za-z_$][\w$]*\b', before_assignment))
                if len(names) < 2:
                    continue
                name = names[-1].group()
                key = _id('state', path, file['snapshot_id'], actual_start, name)
                result[key] = dict(id=key, name=name, file=path, owner=contract['id'],
                                   contract=contract['name'], source_ref=self._ref(path, actual_start, end))
                nodes = [n for n in file['index']['ast_nodes'] if n['kind'] == 'VariableDeclaration'
                         and actual_start <= n['start'] < end
                         and _attrs(file['raw_ast'].get(n['id'], {})).get('stateVariable')]
                result[key]['ast_id'] = nodes[0]['id'] if len(nodes) == 1 else None
        return result

    def _storage_root(self, path, start, end):
        """Only the base of an lvalue is passed by storage reference, not indexes."""
        file = self.files[path]
        nodes = {n['id']: n for n in file['index']['ast_nodes']}
        exact = [n for n in nodes.values() if n['start'] == start and n['end'] == end
                 and n['kind'] in {'Identifier', 'IndexAccess', 'MemberAccess', 'TupleExpression'}]
        if exact:
            raw = file['raw_ast'][exact[0]['id']]
            while _node_kind(raw) in {'IndexAccess', 'MemberAccess', 'TupleExpression'}:
                if _node_kind(raw) == 'TupleExpression':
                    components = raw.get('components', raw.get('children', []))
                    if len(components) != 1 or not isinstance(components[0], dict):
                        return None
                    raw = components[0]
                else:
                    raw = raw.get('baseExpression', raw.get('expression', (raw.get('children') or [{}])[0]))
            node = nodes.get(raw.get('id'))
            return node['start'] if node and _node_kind(raw) == 'Identifier' else None
        masked = file['masked']
        match = re.match(r'\s*([A-Za-z_$][\w$]*)', masked[start:end])
        if not match:
            return None
        root, cursor = start + match.start(1), start + match.end()
        while cursor < end:
            if masked[cursor].isspace():
                cursor += 1
            elif cursor in file['brackets'] and file['brackets'][cursor] <= end:
                cursor = file['brackets'][cursor]
            else:
                member = re.match(r'\.\s*[A-Za-z_$][\w$]*', masked[cursor:end])
                if not member:
                    return None
                cursor += member.end()
        return root

    def _array_mutations(self, dec):
        file, result = self.files[dec['file']], []
        nodes = {n['id']: n for n in file['index']['ast_nodes']}
        for node in nodes.values():
            if node['kind'] != 'FunctionCall' or not dec['start'] <= node['start'] < node['end'] <= dec['end']:
                continue
            raw = file['raw_ast'][node['id']]
            callee = raw.get('expression', (raw.get('children') or [{}])[0])
            attrs = _attrs(callee)
            member = attrs.get('memberName', attrs.get('member_name'))
            if _node_kind(callee) != 'MemberAccess' or member not in {'push', 'pop'}:
                continue
            base = callee.get('expression', (callee.get('children') or [{}])[0])
            kind = _attrs(base).get('type', _attrs(base).get('typeDescriptions', {}).get('typeString', ''))
            location = nodes.get(base.get('id'))
            if isinstance(kind, str) and re.search(r'(?:\[\]|\bbytes)\s+storage\b', kind) and location:
                result.append(dict(start=node['start'], end=node['end'],
                    root=self._storage_root(dec['file'], location['start'], location['end'])))
        # Simple declared array/bytes receivers also work without AST. Complex
        # members require compiler types; no array behavior is inferred by name.
        masked, body = file['masked'], self._body(dec)
        for match in re.finditer(r'\b([A-Za-z_$][\w$]*)\s*\.\s*(?:push|pop)\s*\(', masked[body + 1:dec['end']]):
            start, opening = body + 1 + match.start(), body + match.end()
            end = file['parens'].get(opening)
            if end is None or any(m['start'] <= start < m['end'] for m in result):
                continue
            name = match.group(1)
            declarations = list(re.finditer(r'\b(?:[A-Za-z_$][\w$]*(?:\s*\[\s*\])+|bytes)\s+'
                r'(?:(?:storage|memory|calldata)\s+)*' + re.escape(name) + r'\b', masked[dec['start']:start]))
            valid_local = [m for m in declarations if (scope := self._receiver_binding_scope(dec, dec['start'] + m.start()))
                           and scope[0] <= start < scope[1] and not re.search(r'\b(?:memory|calldata)\b', m.group())]
            owners = {dec['owner'], *self._ancestors(dec['owner'])}
            valid_state = any(s['owner'] in owners and s['name'] == name and re.match(r'\s*(?:bytes\b|[\w$]+\s*\[\s*\])',
                self.files[s['file']]['masked'][s['source_ref']['start']:s['source_ref']['end']]) for s in self.states.values())
            if valid_local or (not declarations and valid_state):
                result.append(dict(start=start, end=end, root=start))
        return result

    def _build_states(self):
        states = self.states
        usages = {key: dict(readers=defaultdict(list), writers=defaultdict(list)) for key in states}
        for code_id, dec in self.declarations.items():
            file, body = self.files[dec['file']], self._body(dec)
            if body < 0:
                continue
            owners = {dec['owner'], *self._ancestors(dec['owner'])}
            names = defaultdict(list)
            for key, state in states.items():
                if state['owner'] in owners:
                    names[state['name']].append(key)
            for name, choices in names.items():
                own = [key for key in choices if states[key]['owner'] == dec['owner']]
                choices = own or choices
                text = file['masked'][dec['start']:dec['end']]
                declarations = list(re.finditer(r'\b(?:u?int\d*|address|bool|bytes\d*|string|[A-Z][\w$]*)'
                                          r'(?:\s*\[[^\]]*\])*\s+(?:(?:memory|storage|calldata|payable)\s+)*'
                                          + re.escape(name) + r'\b', text))
                shadow_scopes = [self._receiver_binding_scope(dec, dec['start'] + m.start()) for m in declarations]
                positions = []
                ranges = [(body + 1, dec['end']), *self.modifier_arguments[code_id]]
                for range_start, range_end in ranges:
                    positions.extend((range_start + match.start(), range_start + match.end())
                                     for match in re.finditer(r'\b' + re.escape(name) + r'\b', file['masked'][range_start:range_end]))
                if positions and (shadow_scopes or len(choices) > 1):
                    self.local_gaps[code_id].append(dict(
                        kind='state_shadowing' if shadow_scopes else 'ambiguous_state',
                        detail='Storage binding for ' + name + ' is uncertain; local shadowing and aliases are not resolved.',
                        source_refs=[self._ref(dec['file'], dec['start'], dec['end'], code_id)]))
                for start, end in positions:
                    prefix = file['masked'][dec['start']:start]
                    member = re.search(r'([\w$]+)\s*\.\s*$', prefix)
                    if member and member.group(1) != 'this':
                        continue
                    occurrence = next((n for n in file['index']['ast_nodes'] if n['kind'] == 'Identifier'
                                       and n['start'] == start and n['end'] == end), None)
                    reference = _attrs(file['raw_ast'].get(occurrence['id'], {})).get('referencedDeclaration') if occurrence else None
                    basis, bound_choices = 'lexical_declaration', choices
                    if type(reference) is int and reference >= 0:
                        bound_choices = [key for key, state in states.items() if state.get('ast_id') == reference
                                         and self._same_unit(dec['file'], state['file'])]
                        basis = 'compiler_ast'
                        if not bound_choices:
                            continue
                    elif not member and any(s is not None and s[0] <= start < s[1] for s in shadow_scopes):
                        continue
                    elif not member and any(s is not None and file['masked'][s[0]:s[0] + 1] == '('
                                             and s[1] <= start for s in shadow_scopes):
                        # A pragma is not an actual compiler binding. Preserve
                        # the existing unknown fallback for expired loop names.
                        continue
                    cursor = end
                    while cursor < dec['end']:
                        while cursor < dec['end'] and file['masked'][cursor].isspace():
                            cursor += 1
                        if cursor in file['brackets']:
                            cursor = file['brackets'][cursor]
                        else:
                            field = re.match(r'\.\s*[A-Za-z_$][\w$]*', file['masked'][cursor:])
                            if field:
                                cursor += field.end()
                            else:
                                break
                    operator = re.match(r'(?:\+\+|--|(?:\*\*|<<|>>|[+\-*/%&|^])?=(?!=))', file['masked'][cursor:])
                    unary = bool(re.search(r'(?:\+\+|--|\bdelete)\s*$', prefix))
                    mutator = any(m['root'] == start for m in self.array_mutations[code_id])
                    storage_argument = False
                    for relation in self.relations.values():
                        if relation.get('source_code_id') != code_id:
                            continue
                        for alternative in relation.get('argument_alternatives', []):
                            if len(alternative['parameters']) != len(alternative['arguments']):
                                continue
                            for parameter, argument in zip(alternative['parameters'], alternative['arguments']):
                                if (argument and self._storage_root(argument['file'], argument['start'], argument['end']) == start
                                        and re.search(r'\bstorage\b', self.files[parameter['file']]['masked'][parameter['start']:parameter['end']])):
                                    storage_argument = True
                    writes = bool(operator or unary or mutator or storage_argument)
                    reads = not writes or unary or mutator or storage_argument or (operator and operator.group() != '=')
                    ref = dict(self._ref(dec['file'], start, cursor, code_id), binding_basis=basis,
                               access_basis='storage_argument' if storage_argument else 'array_mutator' if mutator else 'direct_syntax')
                    for state_id in bound_choices:
                        if reads:
                            usages[state_id]['readers'][code_id].append(ref)
                        if writes:
                            usages[state_id]['writers'][code_id].append(ref)
                        self.states_by_code[code_id].add(state_id)
                        self.state_codes[state_id].add(code_id)
        for state_id, use in usages.items():
            if not use['readers'] and not use['writers']:
                continue
            state = states[state_id]
            key = _id('relation', 'state', state_id)
            references = [state['source_ref']]
            for group in use.values():
                references.extend(ref for refs in group.values() for ref in refs)
            self.relations[key] = dict(id=key, kind='state_dependency',
                state={k: v for k, v in state.items() if k != 'owner'}, source_refs=references,
                readers=[dict(code_id=code, source_refs=refs) for code, refs in sorted(use['readers'].items())],
                writers=[dict(code_id=code, source_refs=refs) for code, refs in sorted(use['writers'].items())],
                resolution='conservative_lexical', status='possible_dependency',
                unknowns=['Storage aliases, assembly, delegatecall, and path feasibility are not resolved.'])
            for code in self.state_codes[state_id]:
                self.relations_by_code[code].add(key)

    def _build_summaries(self):
        for code_id, dec in self.declarations.items():
            owner = self.contracts.get(dec['owner'], {})
            if owner.get('kind') != 'library' or _modifier(dec):
                continue
            file, body = self.files[dec['file']], self._body(dec)
            preconditions = []
            # Only immediately preceding explicit NatSpec precondition tags
            # are extracted; prose is not parsed into executable assertions.
            prefix = file['source'][:dec['start']]
            documentation = re.search(r'(?:(?:///[^\n]*(?:\n|$))\s*)+$|/\*\*(?:(?!\*/)[\s\S])*\*/\s*$', prefix)
            if documentation:
                for assumption in re.finditer(r'@(?:custom:precondition|precondition|pre)\b[^\r\n]*', documentation.group()):
                    start = documentation.start() + assumption.start()
                    end = documentation.start() + assumption.end()
                    preconditions.append(dict(kind='documented_assumption', status='assumption_not_verified',
                                              source_refs=[self._ref(dec['file'], start, end)]))
            if not preconditions:
                preconditions.append(dict(kind='unspecified_caller_assumptions', status='assumption_not_verified',
                    detail='Caller requirements are not inferred from a library name or apparent effect.',
                    source_refs=[self._ref(dec['file'], dec['start'], dec['end'], code_id)]))
            checks = [dict(guard_id=g, kind=self.guards[g]['kind'],
                           status='observed_syntactic_check', source_refs=self.guards[g]['source_refs'])
                      for g in self.guards_by_code[code_id]
                      if self.guards[g]['kind'] in {'require', 'assert', 'revert', 'if', 'while', 'for'}]
            effects = []
            if body >= 0:
                for match in re.finditer(r'\breturn\b[^;]*;', file['masked'][body + 1:dec['end']]):
                    start, end = body + 1 + match.start(), body + 1 + match.end()
                    effects.append(dict(kind='return', condition='Only if execution reaches this return normally.',
                                        source_refs=[self._ref(dec['file'], start, end, code_id)]))
                for anchor in file['index']['anchors']:
                    if self._owns_anchor(dec, anchor) and anchor['kind'] in {'write', 'state_write', 'external_call', 'destruction'}:
                        effects.append(dict(kind=anchor['kind'], condition='Only on a path reaching this operation; success and downstream effects are unknown.',
                            source_refs=[self._ref(dec['file'], anchor['start'], anchor['end'], code_id)]))
                for mutation in self.array_mutations[code_id]:
                    effects.append(dict(kind='write', condition='Only on a path reaching this array mutation.',
                        source_refs=[self._ref(dec['file'], mutation['start'], mutation['end'], code_id)]))
                effects.sort(key=lambda e: (e['source_refs'][0]['start'], e['source_refs'][0]['end']))
            key = _id('summary', code_id)
            self.summaries[key] = dict(id=key, kind='conditional_library_summary', name=dec['name'],
                file=dec['file'], code_id=code_id, source_refs=[self._ref(dec['file'], dec['start'], dec['end'], code_id)],
                preconditions=preconditions, checks=checks, conditional_effects=effects,
                unknowns=['Observed checks may be conditional; their reachability and effectiveness are not proven.',
                          'Argument substitutions, arithmetic/version semantics, aliases, and external effects require verification.'],
                status='source_derived_not_verified', raw_body_optional=not any(
                    self.guards[g]['kind'] not in {'return', 'break', 'continue', 'throw'}
                    for g in self.guards_by_code[code_id]))
            self.summary_by_code[code_id] = key
            if any(p['kind'] == 'documented_assumption' for p in preconditions):
                self.local_gaps[code_id].append(dict(kind='untranslated_precondition', summary_id=key,
                    source_refs=[self._ref(dec['file'], dec['start'], dec['end'], code_id)],
                    detail='Documented caller assumptions have not been translated into verified typed predicates.'))

    def _closure(self, roots):
        """Keep caller protection and all recognized state dependencies intact."""
        upstream, entrypoints = set(), list(roots)
        while entrypoints:
            code = entrypoints.pop()
            if code in upstream:
                continue
            upstream.add(code)
            entrypoints.extend(self.callers[code] | self.modifier_users[code])
        mandatory, visited, pending = set(upstream), set(), list(upstream)
        while pending:
            current = pending.pop()
            if current in visited:
                continue
            visited.add(current)
            related = set(self.modifier_targets[current])
            related.update(self.call_targets[current])
            # Library callers do not all become connected just because they
            # use a common library; when the risk is inside that library they do.
            if current not in self.summary_by_code or current in roots:
                related.update(self.callers[current])
            state_related = set()
            for state in self.states_by_code[current]:
                state_related.update(self.state_codes[state])
            related.update(state_related)
            for target in related:
                summary_id = self.summary_by_code.get(target)
                optional = bool(summary_id and self.summaries[summary_id]['raw_body_optional'])
                if not optional or target in state_related or target in self.modifier_targets[current]:
                    mandatory.add(target)
                if target not in visited:
                    pending.append(target)
        return visited, mandatory

    def result(self):
        bindings, missing = {}, []
        candidates = self.aligned.get('candidates', [])
        ids = [c.get('id') for c in candidates]
        if any(not isinstance(i, str) or not i for i in ids) or len(ids) != len(set(ids)):
            raise ValueError('candidate IDs must be unique nonempty strings')

        def gap(candidate_id, record):
            item = copy.deepcopy(record)
            item['candidate_id'] = candidate_id
            item.setdefault('resolvable_code_ids', [])
            item['id'] = _id('missing', candidate_id, item)
            missing.append(item)

        for candidate in candidates:
            candidate_id, path = candidate['id'], candidate.get('file')
            roots = set()
            anchors = self.files.get(path, {}).get('index', {}).get('anchors', [])
            known_anchors = {a['id']: a for a in anchors}
            for anchor_id in candidate.get('anchor_ids', []):
                anchor = known_anchors.get(anchor_id)
                if anchor is not None:
                    code_id = self.declaration_keys.get((path, anchor['declaration_id']))
                    if code_id is not None:
                        roots.add(code_id)
                else:
                    gap(candidate_id, dict(kind='unresolved_anchor', detail='The reported anchor is absent from this file snapshot.', anchor_id=anchor_id))
            if not roots:
                gap(candidate_id, dict(kind='unlocated_candidate',
                    detail='No reliable risk declaration was located; available source does not establish the reported location.',
                    resolvable_code_ids=sorted(code for code, d in self.declarations.items() if d['file'] == path)))
            pointer_files = set()
            record_ids = set(candidate.get('record_ids', []))
            for evidence in self.aligned.get('risk_evidence', []):
                if evidence.get('id') not in record_ids:
                    continue
                for pointer in evidence.get('source_pointers', []):
                    pointer_path = pointer.get('file', evidence.get('file', path))
                    if not isinstance(pointer_path, str) or pointer_path not in self.files:
                        gap(candidate_id, dict(kind='unresolved_source_file', record_id=evidence['id'],
                            detail='Grounded evidence refers to an unavailable source file: ' + str(pointer_path)))
                        continue
                    file = self.files[pointer_path]
                    start, end = pointer.get('start'), pointer.get('end')
                    if (pointer.get('snapshot_id') != file['snapshot_id']
                            or type(start) is not int or type(end) is not int
                            or not 0 <= start < end <= len(file['source'])
                            or pointer.get('quote') != file['source'][start:end]
                            or not file['masked'][start:end].strip()):
                        gap(candidate_id, dict(kind='unverified_source_pointer', record_id=evidence['id'],
                            detail='An evidence pointer does not match its declared source snapshot and range.'))
                        continue
                    pointer_files.add(pointer_path)
                    # Explicit facts can be outside the warning's anchor
                    # declaration. Preserve every intersecting declaration in
                    # full, including the guards/dependencies it brings. This
                    # adds evidence without changing the risk's alignment.
                    roots.update(code for code, dec in self.declarations.items()
                                 if dec['file'] == pointer_path and dec['start'] < end and start < dec['end'])
            state_files = set()
            owners = {self.declarations[code]['owner'] for code in roots} - {None}
            if not owners:
                owners = {c['id'] for c in self.contracts.values() if c['file'] == path}
            for owner in list(owners):
                owners.update(self._ancestors(owner))
            for declared_name in candidate.get('state_variables', []):
                name = declared_name.split('[', 1)[0].strip()
                qualifier, _, plain_name = name.rpartition('.')
                choices = [s for s in self.states.values() if s['owner'] in owners
                           and s['name'] == plain_name
                           and (not qualifier or qualifier == 'this' or qualifier == s['contract'])]
                if len(choices) != 1:
                    gap(candidate_id, dict(kind='ambiguous_state' if choices else 'unresolved_state',
                        detail='Candidate-declared state ' + declared_name + ' does not bind to one known storage declaration.'))
                for state in choices:
                    roots.update(self.state_codes[state['id']])
                    state_files.add(state['file'])
            visited, mandatory = self._closure(roots)
            files = {self.declarations[c]['file'] for c in visited} | state_files | pointer_files
            if path in self.files:
                files.add(path)
            elif path is not None:
                gap(candidate_id, dict(kind='unresolved_source_file', detail='Candidate source file is unavailable: ' + str(path)))
            guard_ids = {g for code in visited for g in self.guards_by_code[code]}
            summary_ids = {self.summary_by_code[c] for c in visited if c in self.summary_by_code}
            relation_ids = {r for code in visited for r in self.relations_by_code[code]}
            # A relation may name another caller without selecting its body;
            # keep only relationships originating in the actual closure.
            relation_ids = {r for r in relation_ids if self.relations[r]['kind'] != 'call_dependency'
                            or self.relations[r]['source_code_id'] in visited}
            code_ids = mandatory | {c for file in files for c in self.file_scaffolds[file]}
            for code in sorted(visited):
                for record in self.local_gaps[code]:
                    gap(candidate_id, record)
                if code not in mandatory and code in self.summary_by_code:
                    gap(candidate_id, dict(kind='library_implementation',
                        detail='A conditional summary is present; the full library implementation is available for source verification.',
                        summary_id=self.summary_by_code[code], resolvable_code_ids=[code],
                        source_refs=[self._ref(self.declarations[code]['file'], self.declarations[code]['start'], self.declarations[code]['end'], code)]))
            owner_ids = {self.declarations[c]['owner'] for c in visited} - {None}
            for owner in list(owner_ids):
                owner_ids.update(self._ancestors(owner))
            for owner in sorted(owner_ids):
                for record in self.contract_gaps[owner]:
                    gap(candidate_id, record)
            for file in sorted(files):
                for imported in self.imports[file]:
                    if len(imported['files']) != 1:
                        gap(candidate_id, dict(kind='ambiguous_import' if imported['files'] else 'unresolved_import',
                            detail='Import ' + str(imported['target']) + ' does not identify exactly one supplied source file.',
                            source_refs=[imported['source_ref']]))
            bindings[candidate_id] = dict(code_ids=sorted(code_ids), guard_ids=sorted(guard_ids),
                                         summary_ids=sorted(summary_ids), state_relation_ids=sorted(relation_ids))
        unique_missing = {m['id']: m for m in missing}
        return dict(code=sorted(self.code.values(), key=lambda c: (c['file'], c['start'], c['end'])),
                    control_scopes=self.control_scopes,
                    guards=sorted(self.guards.values(), key=lambda g: g['id']),
                    summaries=sorted(self.summaries.values(), key=lambda s: s['id']),
                    state_relations=sorted(self.relations.values(), key=lambda r: r['id']),
                    bindings=bindings, missing=sorted(unique_missing.values(), key=lambda m: m['id']),
                    limitations=[
                        'Source reconstruction is conservative lexical analysis, not a control-flow, reachability, or safety proof.',
                        'Modifier order and underscore continuations describe source structure; branch reachability and repeated execution remain unproven.',
                        'Import aliases and inheritance candidates retain file identity; ambiguous overloads and duplicate names are never silently selected.',
                        'State readers/writers are possible dependencies; storage aliases, assembly, dynamic dispatch, and compiler-specific behavior remain incomplete.',
                        'Library preconditions are assumptions; observed checks and effects remain conditional. Full omitted implementations are available only through advertised source IDs.',
                    ])


def build_shared_context(aligned):
    """Build a reusable catalogue and complete candidate evidence bindings.

    The input is not mutated. All catalogue identifiers include file and snapshot
    identity, even when two dependencies have byte-for-byte identical sources.
    """
    return _Builder(aligned).result()


def _program_source_facts(builder):
    facts = [copy.deepcopy(fact) for groups in (builder.local_gaps, builder.contract_gaps)
             for rows in groups.values() for fact in rows]
    for imports in builder.imports.values():
        for imported in imports:
            if len(imported['files']) != 1:
                facts.append(dict(kind='ambiguous_import' if imported['files'] else 'unresolved_import',
                    detail='Import ' + str(imported['target']) + ' does not identify exactly one supplied source file.',
                    source_refs=[copy.deepcopy(imported['source_ref'])]))
    return dict(code=copy.deepcopy(list(builder.code.values())), unresolved_facts=facts)


def build_program_source_facts(aligned):
    """Catalogue unknown facts in every declaration/contract, even without risk anchors."""
    return _program_source_facts(_Builder(aligned))


def build_complete_context(aligned):
    """Keep the complete structured catalogue and program-wide unknown facts.

    Candidate bindings retain the normal conservative closure. The caller must
    explicitly bind any additional whole-program review questions.
    """
    builder = _Builder(aligned)
    context = builder.result()
    context['source_review_scope'] = dict(
        coverage='complete_provided_source_snapshots',
        unresolved_facts=_program_source_facts(builder)['unresolved_facts'])
    return context


def select_context(context, candidate_ids, extra_code_ids=()):
    """Return full bound evidence plus explicitly requested catalogue entries.

    Unknown candidate/code identifiers are errors, not silently ignored requests.
    No source text or guard is shortened to fit a budget; callers must group whole
    candidates or report an incomplete analysis when the package will not fit.
    """
    if isinstance(candidate_ids, str) or isinstance(extra_code_ids, str):
        raise ValueError('candidate_ids and extra_code_ids must be collections of IDs')
    selected_ids, extras = set(candidate_ids), set(extra_code_ids)
    if selected_ids - set(context['bindings']):
        raise ValueError('unknown candidate ID in context selection')
    known_code = {c['id'] for c in context['code']}
    if extras - known_code:
        raise ValueError('extra code IDs must belong to the same context catalogue')
    bindings = {key: value for key, value in context['bindings'].items() if key in selected_ids}
    wanted = {field: {item for binding in bindings.values() for item in binding[field]}
              for field in ('code_ids', 'guard_ids', 'summary_ids', 'state_relation_ids')}
    wanted['code_ids'].update(extras)
    result = {collection: [item for item in context[collection] if item['id'] in wanted[field]]
              for collection, field in (('code', 'code_ids'), ('guards', 'guard_ids'),
                                        ('summaries', 'summary_ids'), ('state_relations', 'state_relation_ids'))}
    for collection, field in (('code', 'code_ids'), ('guards', 'guard_ids'),
                              ('summaries', 'summary_ids'), ('state_relations', 'state_relation_ids')):
        if {item['id'] for item in result[collection]} != wanted[field]:
            raise ValueError('context binding refers to missing ' + collection)
    result.update(bindings=bindings,
                  missing=[m for m in context['missing'] if m['candidate_id'] in selected_ids],
                  limitations=context['limitations'])
    if 'source_review_scope' in context:
        result['source_review_scope'] = context['source_review_scope']
    result = copy.deepcopy(result)
    for guard in result['guards']:
        if 'candidate_relations' in guard:
            guard['candidate_relations'] = [r for r in guard['candidate_relations'] if r['candidate_id'] in selected_ids]
    return result
