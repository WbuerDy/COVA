"""Bounded, source-grounded review questions for gaps in analyzer coverage.

Patterns establish a place to investigate, never a vulnerability or safety
verdict. No model calls, benchmark identities, truth, or previous predictions
participate. Native subtypes remain native; family scoring is a separate step.
"""
import copy
import re
from collections import Counter, defaultdict

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.common.schema import digest
from contract_evidence.source.source_index import _mask, _pairs

POLICY = 'source_patterns_v1'
MAX_CANDIDATES = 12
MAX_PER_CATEGORY = 2
_RUN_ID = 'local-source-patterns:v1'
_IDENTIFIER = r'[A-Za-z_$][\w$]*'


def _storage_contexts(masked, declarations):
    """Bind supported storage shapes to one lexical contract, never just a name.

    This deliberately excludes inherited members, structs, aliases and ambiguous
    declarations. Discovery needs a concrete question, not guessed slot identity.
    """
    braces = _pairs(masked)
    contracts = [(m.group(1), m.end() - 1, braces[m.end() - 1])
                 for m in re.finditer(r'\bcontract\s+(' + _IDENTIFIER + r')[^{;]*\{', masked)
                 if m.end() - 1 in braces]
    shapes = defaultdict(dict)
    array = r'(?:u?int\d*|address|bool|bytes\d*)\s*\[\s*\]'
    allowance = r'mapping\s*\(\s*address\s*=>\s*mapping\s*\(\s*address\s*=>\s*uint\d*\s*\)\s*\)'
    pattern = r'\b(' + allowance + '|' + array + r'|address(?:\s+payable)?)\s+(?:(?:public|private|internal)\s+)*(' + _IDENTIFIER + r')\s*;'
    for match in re.finditer(pattern, masked):
        owners = [(name, start, end) for name, start, end in contracts
                  if start < match.start() and match.end() < end]
        if len(owners) != 1:
            continue
        _, start, end = owners[0]
        # A struct field or a local variable is not a contract storage member.
        if any(start < left <= match.start() < right <= end for left, right in braces.items()):
            continue
        name = match.group(2)
        shape = ('allowance' if match.group(1).startswith('mapping') else
                 'array' if '[' in match.group(1) else 'recipient')
        shapes[start][name] = shape if name not in shapes[start] else None
    contexts = {}
    for declaration in declarations.values():
        owners = [(name, start, end) for name, start, end in contracts
                  if start < declaration['start'] and declaration['end'] < end]
        if len(owners) != 1:
            continue
        contract, start, _ = owners[0]
        body = masked[declaration['start']:declaration['end']]
        visible = {}
        for name, shape in shapes[start].items():
            # Statement keywords cannot begin a type. In particular, a return
            # of the storage value is a read, not a shadowing declaration.
            shadow = re.search(r'\b(?:mapping\s*\([^;{}]*\)|'
                               r'(?!(?:return|delete|emit|else|do|throw|revert|new)\b)' + _IDENTIFIER +
                               r'(?:\s*\[[^\]]*\])*)\s+'
                               r'(?:(?:memory|storage|calldata|payable)\s+)*' +
                               re.escape(name) + r'\b', body)
            if shape and not shadow:
                visible[name] = shape
        contexts[declaration['id']] = dict(contract_start=start, contract=contract, storage=visible)
    return contexts


def _entry_header(masked, declaration, context):
    header = masked[declaration['start']:masked.find('{', declaration['start'], declaration['end'])]
    if (not re.match(r'function\b', header) or declaration['name'] == context['contract']
            or re.search(r'\b(?:private|internal)\b', header)):
        return ''
    return header


def _entry_parameters(masked, declaration, context):
    """Only direct, externally callable entries with simple typed parameters."""
    header = _entry_header(masked, declaration, context)
    if not header:
        return {}
    opening = header.find('(')
    close = _pairs(header, '(', ')').get(opening)
    if close is None:
        return {}
    return {name: ('address' if kind.startswith('address') else 'uint')
            for kind, name in re.findall(r'\b(address(?:\s+payable)?|uint\d*)\s+(' + _IDENTIFIER + r')\b',
                                         header[opening + 1:close - 1])}


def _storage_questions(anchors, declarations, masked):
    """Return categories for existing anchors; these are not execution proofs."""
    from contract_evidence.source.control_scope import control_scopes

    contexts = _storage_contexts(masked, declarations)
    parens = _pairs(masked, '(', ')')
    compact = {a['id']: re.sub(r'\s+', '', masked[a['start']:a['end']]) for a in anchors}
    found = defaultdict(set)
    loops = {}
    parameters = {}
    for key, context in contexts.items():
        declaration = declarations[key]
        opening = masked.find('{', declaration['start'], declaration['end'])
        loops[key] = [s for s in control_scopes(masked, opening + 1, declaration['end'] - 1)['scopes']
                      if s['kind'] in ('for', 'while')] if opening >= 0 else []
        parameters[key] = _entry_parameters(masked, declaration, context)
    spent = set()
    replacements = []
    loop_questions = set()
    for anchor in sorted(anchors, key=lambda a: (a['start'], a['end'], a['kind'])):
        key = anchor['declaration_id']
        context = contexts.get(key)
        if context is None:
            continue
        text = compact[anchor['id']]
        for name, shape in context['storage'].items():
            escaped = re.escape(name)
            if shape == 'array':
                write = anchor['kind'] == 'state_write'
                cleanup = write and re.fullmatch(escaped +
                    r'(?:=new(?:u?int\d*|address|bool|bytes\d*)\[\]\([^;{}]+\)|\.length=0)', text)
                array_write = write and re.match(escaped + r'(?:\[|\.length(?:=|\+=|-=|\+\+|--))', text)
                push = anchor['kind'] == 'call' and re.fullmatch(escaped + r'\.(?:push|pop)\([^;{}]*\)', text)
                if cleanup:
                    found[anchor['id']].add('SWC-128')
                if array_write or push:
                    enclosing = [loop for loop in loops[key]
                                 if loop['body_start'] <= anchor['start'] and anchor['end'] <= loop['body_end']]
                    if enclosing:
                        loop = min(enclosing, key=lambda s: s['body_end'] - s['body_start'])
                        identity = (key, loop['guard_start'], loop['guard_end'])
                        # One exact operation represents a loop question so its
                        # many writes do not displace separate cleanup sites.
                        if identity not in loop_questions:
                            found[anchor['id']].add('SWC-128')
                            loop_questions.add(identity)
            elif shape == 'allowance' and anchor['kind'] == 'state_write' and parameters[key]:
                params = parameters[key]
                replacement = re.fullmatch(escaped + r'\[msg\.sender\]\[(' + _IDENTIFIER +
                                           r')\]=(' + _IDENTIFIER + r')', text)
                if replacement and params.get(replacement[1]) == 'address' and params.get(replacement[2]) == 'uint':
                    replacements.append((anchor['id'], context['contract_start'], name, key))
                slot = escaped + r'\[(' + _IDENTIFIER + r')\]\[msg\.sender\]'
                debit = re.fullmatch(slot + r'-=(' + _IDENTIFIER + r')', text)
                if not debit:
                    debit = re.fullmatch(slot + r'=' + escaped + r'\[\1\]\[msg\.sender\](?:-(' +
                                         _IDENTIFIER + r')|\.sub\((' + _IDENTIFIER + r')\))', text)
                if debit and params.get(debit[1]) == 'address' and any(
                        params.get(amount) == 'uint' for amount in debit.groups()[1:] if amount):
                    spent.add((context['contract_start'], name, key))
            elif (shape == 'recipient' and anchor['kind'] == 'external_call'
                  and _entry_header(masked, declarations[key], context)):
                call = re.fullmatch(escaped + r'\.(send|transfer)\([^;{}]*\)', text)
                if not call:
                    continue
                # A failed refund may block replacing a stored recipient. A
                # plain unchecked send or a caller-local payment is different.
                checked = call[1] == 'transfer' or any(
                    m.end() <= anchor['start'] and anchor['end'] < parens.get(m.end() - 1, -1)
                    and re.sub(r'\s+', '', masked[m.end():parens[m.end() - 1] - 1]) == text
                    for m in re.compile(r'\b(?:require|assert)\s*\(').finditer(
                        masked, declarations[key]['start'], anchor['start']))
                replaced = any(a['declaration_id'] == key and a['kind'] == 'state_write'
                               and a['start'] >= anchor['end']
                               and compact[a['id']] == name + '=msg.sender' for a in anchors)
                if checked and replaced:
                    found[anchor['id']].add('SWC-113')
    for anchor_id, contract, name, function in replacements:
        if any(c == contract and n == name and f != function for c, n, f in spent):
            found[anchor_id].add('SWC-114')
    return found


def _categories(anchor, declaration, masked):
    text = masked[anchor['start']:anchor['end']]
    body = masked[declaration['start']:declaration['end']]
    kind = anchor['kind']
    found = set()
    if kind == 'arithmetic':
        found.add('SWC-101')
    if kind == 'destruction':
        found.add('SWC-106')
    if kind == 'external_call':
        if re.search(r'\.\s*(?:call|send|delegatecall|callcode|staticcall)\b', text):
            found.add('SWC-104')
        if re.search(r'\.\s*delegatecall\b', text):
            found.add('SWC-112')
        if re.search(r'\.\s*(?:send|transfer|value)\s*\(|\{\s*value\s*:', text):
            found.add('SWC-105')
        # An external call in a loop is only a DoS question. A loop elsewhere
        # in the function is insufficient; use its lexical enclosing braces.
        prefix = masked[declaration['start']:anchor['start']]
        depth = 0
        enclosing = []
        for match in re.finditer(r'\b(?:for|while)\s*\([^;{}]*(?:;[^{}]*)?\)\s*\{|[{}]', prefix):
            token = match.group()
            if token == '}':
                depth -= 1
                enclosing = [level for level in enclosing if level <= depth]
            else:
                depth += 1
                if token != '{':
                    enclosing.append(depth)
        if enclosing:
            found.add('SWC-128')
            if re.search(r'\.\s*transfer\s*\(', text):
                found.add('SWC-113')
    if kind == 'environment':
        if re.search(r'\btx\s*\.\s*origin\b', text):
            found.add('SWC-115')
        if re.search(r'\b(?:now|block\s*\.\s*(?:timestamp|number))\b', text):
            found.add('SWC-116')
        # The chain value and hash/modulo must occur in the same declaration;
        # the verifier still has to prove their actual data/loss relationship.
        if re.search(r'\b(?:now|block\s*\.\s*(?:timestamp|number|difficulty|prevrandao|blockhash))\b', text):
            if re.search(r'\b(?:keccak256|sha256|blockhash)\s*\(|%', body):
                found.add('SWC-120')
    # Storage questions require cross-operation bindings in _storage_questions;
    # a generic approve signature remains insufficient.
    return found


def _covers_source_site(candidate, anchor, anchors):
    """A mixed warning cannot suppress an exact hash-call review question."""
    if (candidate['category'] == 'SWC-120'
            and (anchor['kind'] == 'call' and re.match(r'blockhash\s*\(', _mask(anchor['text']))
                 or anchor['kind'] == 'environment' and re.fullmatch(
                     r'block\s*\.\s*blockhash', _mask(anchor['text']).strip()))):
        return all(key in anchors and anchor['start'] <= anchors[key]['start']
                   and anchors[key]['end'] <= anchor['end'] for key in candidate['anchor_ids'])
    return True


def discover_candidates(record, labels, *, policy=POLICY, alignment_k_hop=3, max_ambiguity_sinks=3):
    """Return a copied input and an audit; do not discard original reports."""
    if policy != POLICY:
        raise ValueError('Unknown candidate discovery policy')
    if any(r.get('id') == _RUN_ID for r in record.get('tool_runs', [])):
        raise ValueError('Reserved source discovery run identity already exists')
    from contract_evidence.evidence.model.evidence_normalization import normalize_record
    normalized, _ = normalize_record(record, labels)
    aligned = align_candidates(normalized, alignment_k_hop=alignment_k_hop,
                               max_ambiguity_sinks=max_ambiguity_sinks)
    anchors = {path: {a['id']: a for a in file['index']['anchors']}
               for path, file in aligned['files'].items()}
    covered = {(c['file'], c['category'], anchors[c['file']][key]['start'], anchors[c['file']][key]['end'])
               for c in aligned['candidates'] if c['alignment'] not in ('unlocated', 'rejected')
               for key in c['anchor_ids'] if key in anchors.get(c['file'], {})
               and _covers_source_site(c, anchors[c['file']][key], anchors[c['file']])}
    proposals = defaultdict(list)
    seen = set()
    free_hash_shadowed = any(d['name'] == 'blockhash' for file in aligned['files'].values()
                             for d in file['index']['declarations'])
    for filename, file in sorted(aligned['files'].items()):
        masked = _mask(file['source'])
        declarations = {d['id']: d for d in file['index']['declarations']}
        storage_questions = _storage_questions(file['index']['anchors'], declarations, masked)
        for anchor in sorted(file['index']['anchors'], key=lambda a: (a['start'], a['end'], a['kind'])):
            declaration = declarations[anchor['declaration_id']]
            categories = _categories(anchor, declaration, masked) | storage_questions.get(anchor['id'], set())
            if (not free_hash_shadowed and anchor['kind'] == 'call'
                    and re.match(r'blockhash\s*\(', masked[anchor['start']:anchor['end']])):
                categories.add('SWC-120')
            for category in sorted(categories):
                key = (filename, category, anchor['start'], anchor['end'])
                if category not in labels or key in covered or key in seen:
                    continue
                seen.add(key)
                proposals[category].append(dict(id='source-pattern-' + digest(key + (file['snapshot_id'],))[:24],
                    source='source_patterns', tool_run_id=_RUN_ID, category=category,
                    detector=POLICY, polarity='neutral', file=filename, snapshot_id=file['snapshot_id'],
                    quotes=[file['source'][anchor['start']:anchor['end']]], lines=list(anchor['lines']),
                    location_range=dict(start=anchor['start'],end=anchor['end'],
                                        quote=file['source'][anchor['start']:anchor['end']]),
                    facts=[dict(start=anchor['start'], end=anchor['end'],
                                quote=file['source'][anchor['start']:anchor['end']])],
                    description='Source pattern review question; risk and applicable protection are unverified.'))
    # A concrete block-hash source is more specific than declaration-wide
    # hash/modulo co-occurrence. Choose within each existing category quota,
    # then retain source order so an unchanged selected set is not reordered.
    # This prioritizes a review site, not its use or exploitability.
    for category, rows in proposals.items():
        ranked = sorted(enumerate(rows), key=lambda entry: not re.match(
            r'(?:block\s*\.\s*blockhash\s*$|blockhash\s*\()', _mask(entry[1]['quotes'][0])))
        retained = {index for index, _ in ranked[:MAX_PER_CATEGORY]}
        proposals[category] = ([row for index, row in enumerate(rows) if index in retained] +
                               [row for index, row in enumerate(rows) if index not in retained])
    # Round-robin categories prevents one plentiful pattern consuming the cap.
    selected = []
    for index in range(MAX_PER_CATEGORY):
        for category in sorted(proposals):
            if index < len(proposals[category]) and len(selected) < MAX_CANDIDATES:
                selected.append(proposals[category][index])
    value = copy.deepcopy(record)
    value.setdefault('evidence', []).extend(selected)
    if selected:
        value.setdefault('tool_runs', []).append(dict(id=_RUN_ID, tool='source_patterns', status='ok',
            supports=None, scope={'files': sorted({r['file'] for r in selected})}))
    audit = dict(policy=POLICY, max_candidates=MAX_CANDIDATES, max_per_category=MAX_PER_CATEGORY,
                 max_ambiguity_sinks=max_ambiguity_sinks,
                 semantics='Unverified source-pattern hypotheses; silence and omitted patterns are not safety.',
                 proposed_count=sum(map(len, proposals.values())), generated_reports=copy.deepcopy(selected),
                 omitted_by_limit=sum(map(len, proposals.values())) - len(selected),
                 added_by_category=dict(sorted(Counter(r['category'] for r in selected).items())))
    return value, audit
