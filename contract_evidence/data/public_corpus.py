"""Local Solidity exposure inventory and conservative public-source clone grouping.

The SQLite artifact contains hashes and hash sequences, never copied source text.
No vulnerability truth is inferred from source code or a directory name.
"""
from collections import Counter, defaultdict
from difflib import SequenceMatcher
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import struct
from urllib.parse import urlparse
import zlib

from contract_evidence.common.taxonomy import SMARTBUGS_FAMILIES, SMARTBUGS_FAMILY_MAP


POLICY = {
    'version': 'public-solidity-exclusion-v1',
    'near_min_tokens': 100, 'near_length_ratio': .90,
    'near_shingle_size': 5, 'near_jaccard': .90, 'near_sequence_ratio': .95,
    'candidate_retrieval': 'complete Jaccard prefix filtering over sorted 64-bit shingle hashes',
    'identifier_normalization': 'consistent first-use renaming for exact clones; anonymous identifiers for near clones; preserve keywords, builtins, strings, and literals',
    'existing_match_scope': 'individual complete source or recorded visible source fragment; no whole-project propagation',
    'split_policy': 'connected components of repository/project identity, exact/near clones, and explicit variant links; revision independent',
    'limits': [
        'Lexical clone checks do not prove semantic independence or detect arbitrary rewrites.',
        'Near matching requires whole-source length, set-shingle, and sequence agreement; containment alone never rejects a whole program.',
        'Exact source identities use SHA-256; near fingerprints use 64-bit hashes and remain a conservative heuristic.',
        'Family coverage is observed metadata/path taxonomy coverage, not independently validated vulnerability truth.',
        'Excluded dependency/environment/model/cache directories, non-source prose, unsupported binary formats, and explicitly reported unreadable files are outside inventory scope.',
    ],
}
RESERVED = set('''abstract after alias apply auto case catch constant constructor contract default define delete do else emit enum error event external fallback false final for from function global if immutable implements import in indexed inline interface internal is let library mapping match memory modifier new null of override partial payable pragma private promise public pure receive reference relocatable return returns sealed sizeof static storage struct supports switch transient true try type typedef typeof unchecked using var view virtual while assembly break continue leave address bool byte bytes string int uint fixed ufixed calldata solidity anonymous wei gwei ether seconds minutes hours days weeks years msg sender value data sig block timestamp number coinbase difficulty prevrandao basefee gaslimit chainid tx origin gasprice now this super abi encode encodePacked encodeWithSelector encodeWithSignature decode balance code codehash call delegatecall staticcall send transfer value gas selfdestruct suicide require assert revert keccak256 sha256 ripemd160 ecrecover addmod mulmod gasleft blockhash log0 log1 log2 log3 log4'''.split())
MEMBERS = set('sender value data sig timestamp number coinbase difficulty prevrandao basefee gaslimit chainid origin gasprice encode encodePacked encodeWithSelector encodeWithSignature decode balance code codehash call delegatecall staticcall send transfer gas'.split())
RESERVED -= MEMBERS
TOKEN = re.compile(r'''//[^\n\r]*|/\*[\s\S]*?\*/|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|[A-Za-z_$][\w$]*|0[xX][0-9A-Fa-f_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?|>>=|<<=|\*\*=|=>|==|!=|<=|>=|&&|\|\||\+\+|--|\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<|>>|\*\*|[^\s]''')
IDENTIFIER = re.compile(r'[A-Za-z_$][\w$]*\Z')
TYPE_NAME = re.compile(r'(?:u?int\d*|bytes\d*|u?fixed\d*x\d*)\Z')
SOURCE_KEYS = {'source', 'source_code', 'sourceCode', 'code', 'input', 'original_source', 'fixed_source', 'vulnerable_source'}
SKIP_DIRS = {'.git', '.hg', '__pycache__', 'node_modules', '.models', 'models', '.cache', 'cache', 'site-packages', '.local-runtime', 'checkpoints', 'wandb'}
FAMILY_MAP = {**SMARTBUGS_FAMILY_MAP, 'SWC-109': 'uninitialized_storage'}


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'))


def _sha(value):
    return hashlib.sha256(value if isinstance(value, bytes) else value.encode('utf-8')).hexdigest()


def _tokens(source, rename=None):
    tokens = [m[0] for m in TOKEN.finditer(source) if not m[0].startswith(('//', '/*'))]
    if rename:
        names = {}
        for i, token in enumerate(tokens):
            member = i > 0 and tokens[i - 1] == '.' and token in MEMBERS
            if IDENTIFIER.fullmatch(token) and token not in RESERVED and not member and not TYPE_NAME.fullmatch(token):
                tokens[i] = '<id>' if rename == 'anonymous' else names.setdefault(token, '<id%d>' % len(names))
    return tokens


def fingerprint(source):
    tokens = _tokens(source)
    return {'source_sha256': _sha(source), 'token_sha256': _sha(_json(tokens)),
            'identifier_sha256': _sha(_json(_tokens(source, 'consistent'))), 'token_count': len(tokens)}


def _sequence(source):
    return tuple(int.from_bytes(hashlib.blake2b(t.encode('utf-8'), digest_size=8).digest(), 'big') for t in _tokens(source, 'anonymous'))


def _shingles(sequence):
    size = POLICY['near_shingle_size']
    return {hashlib.blake2b(struct.pack('>' + 'Q' * size, *sequence[i:i + size]), digest_size=8).digest()
            for i in range(len(sequence) - size + 1)}


def _prefix(shingles):
    # Exact necessary candidate condition for Jaccard >= t under a global order.
    return sorted(shingles)[:len(shingles) - math.ceil(POLICY['near_jaccard'] * len(shingles)) + 1]


def _near(sequence, other):
    if min(len(sequence), len(other)) < POLICY['near_min_tokens']:
        return None
    ratio = min(len(sequence), len(other)) / max(len(sequence), len(other))
    if ratio < POLICY['near_length_ratio']:
        return None
    left, right = _shingles(sequence), _shingles(other)
    jaccard = len(left & right) / len(left | right)
    if jaccard < POLICY['near_jaccard']:
        return None
    similarity = SequenceMatcher(None, sequence, other, autojunk=False).ratio()
    if similarity < POLICY['near_sequence_ratio']:
        return None
    return {'jaccard': jaccard, 'sequence_ratio': similarity, 'length_ratio': ratio}


def _family_hints(value):
    result = set()
    if isinstance(value, str):
        if value in FAMILY_MAP:
            result.add(FAMILY_MAP[value])
        elif value in SMARTBUGS_FAMILIES:
            result.add(value)
    elif isinstance(value, dict):
        for key in ('category', 'family', 'truth', 'targets', 'vulnerabilities', 'categories', 'labels'):
            if key in value:
                result.update(_family_hints(value[key]))
    elif isinstance(value, list):
        for item in value:
            result.update(_family_hints(item))
    return result


def _unnumber(source):
    lines = source.splitlines()
    nonempty = [line for line in lines if line.strip()]
    if nonempty and all(re.match(r'^\s*\d+\s*[:|]\s?', line) for line in nonempty):
        return '\n'.join(re.sub(r'^\s*\d+\s*[:|] ?', '', line) for line in lines)
    return source


def _embedded(value, pointer='', families=()):
    if isinstance(value, dict):
        families = set(families) | _family_hints(value)
        for key, child in value.items():
            escaped = str(key).replace('~', '~0').replace('/', '~1')
            if isinstance(child, str):
                text = child.strip()
                if text.startswith(('{', '[')):
                    try:
                        parsed = json.loads(child)
                    except (ValueError, RecursionError):
                        parsed = None
                    if isinstance(parsed, (dict, list)):
                        yield from _embedded(parsed, pointer + '/' + escaped + '/$json', families)
                        continue
                code = _unnumber(child)
                source_key = key in SOURCE_KEYS or str(key).lower().endswith('.sol')
                looks_like_source = bool(re.search(r'\b(?:pragma\s+solidity|(?:contract|library|interface)\s+\w+\s*[^;]*\{)', code))
                if (source_key and re.search(r'[;{}]', code)) or looks_like_source:
                    fences = list(re.finditer(r'```(?:solidity|sol)?\s*\n([\s\S]*?)```', code))
                    if fences:
                        for i, match in enumerate(fences):
                            yield pointer + '/' + escaped + '/$fence' + str(i), _unnumber(match[1]), sorted(families)
                    else:
                        yield pointer + '/' + escaped, code, sorted(families)
            elif isinstance(child, (dict, list)):
                yield from _embedded(child, pointer + '/' + escaped, families)
    elif isinstance(value, list):
        for i, child in enumerate(value):
            yield from _embedded(child, pointer + '/' + str(i), families)


def _is_excluded(path, excluded):
    return any(path == p or p in path.parents for p in excluded)


def iter_existing_sources(root, excluded_roots=(), errors=None, file_counts=None, included_roots=None):
    """Read all accessible source files and structured source embeddings in a tree."""
    root = Path(root).resolve(); excluded = [Path(p).resolve() for p in excluded_roots]
    included = None if included_roots is None else [Path(p).resolve() for p in included_roots]
    errors = errors if errors is not None else []
    file_counts = file_counts if file_counts is not None else Counter()
    for directory, directories, files in os.walk(root, followlinks=False):
        directories[:] = sorted(d for d in directories if d not in SKIP_DIRS and not d.startswith(('.venv', 'venv'))
                                and not _is_excluded((Path(directory) / d).resolve(), excluded)
                                and (included is None or any(p == (Path(directory) / d).resolve()
                                     or p in (Path(directory) / d).resolve().parents
                                     or (Path(directory) / d).resolve() in p.parents for p in included)))
        for filename in sorted(files):
            path = Path(directory) / filename
            if path.suffix.lower() not in {'.sol', '.json', '.jsonl', '.ndjson', '.txt'} or _is_excluded(path.resolve(), excluded):
                continue
            if included is not None and not _is_excluded(path.resolve(), included):
                continue
            relative = str(path.relative_to(root)); file_counts[path.suffix.lower()] += 1
            try:
                raw = path.read_bytes(); text = raw.decode('utf-8-sig', errors='replace')
                hints = sorted(set(path.parts) & set(SMARTBUGS_FAMILIES))
                if path.suffix.lower() == '.sol':
                    yield relative, text, hints, _sha(raw)
                elif path.suffix.lower() == '.txt':
                    if re.search(r'\bpragma\s+solidity\b', text):
                        yield relative, text, hints, _sha(raw)
                elif path.suffix.lower() in {'.jsonl', '.ndjson'}:
                    for i, line in enumerate(text.splitlines()):
                        if line.strip():
                            try:
                                value = json.loads(line)
                            except ValueError as error:
                                errors.append({'path': relative, 'line': i + 1, 'error': str(error)}); continue
                            for pointer, code, families in _embedded(value, '/line/' + str(i + 1), hints):
                                yield relative + '#' + pointer, code, families, _sha(code)
                else:
                    for pointer, code, families in _embedded(json.loads(text), '', hints):
                        yield relative + '#' + pointer, code, families, _sha(code)
            except (OSError, ValueError, RecursionError) as error:
                errors.append({'path': relative, 'error': str(error)})


class ExclusionIndex:
    def __init__(self, path):
        self.path = Path(path)
        self.connection = sqlite3.connect(str(path))
        self.connection.row_factory = sqlite3.Row

    def close(self):
        self.connection.close()

    def summary(self):
        return json.loads(self.connection.execute('SELECT value FROM metadata WHERE key="summary"').fetchone()[0])

    def matches(self, source):
        fp = fingerprint(source)
        for column, method in [('source_sha256', 'exact'), ('token_sha256', 'tokens'), ('identifier_sha256', 'identifiers')]:
            rows = self.connection.execute('SELECT id, locator, source_sha256 FROM sources WHERE ' + column + '=? ORDER BY locator', (fp[column],)).fetchall()
            if rows:
                return [{'method': method, 'locator': row['locator'], 'source_sha256': row['source_sha256']} for row in rows]
        if fp['token_count'] < POLICY['near_min_tokens']:
            return []
        sequence = _sequence(source); prefix = _prefix(_shingles(sequence))
        candidates = set()
        for start in range(0, len(prefix), 500):
            chunk = prefix[start:start + 500]
            if not chunk:
                continue
            query = ('SELECT DISTINCT s.id FROM prefixes p JOIN sources s ON s.id=p.source_id WHERE p.hash IN ('
                     + ','.join('?' for _ in chunk) + ') AND s.token_count BETWEEN ? AND ?')
            candidates.update(row[0] for row in self.connection.execute(query, [*chunk, math.ceil(len(sequence) * POLICY['near_length_ratio']), math.floor(len(sequence) / POLICY['near_length_ratio'])]))
        matches = []
        for key in sorted(candidates):
            row = self.connection.execute('SELECT locator, source_sha256, sequence FROM sources WHERE id=?', (key,)).fetchone()
            raw = zlib.decompress(row['sequence'])
            other = struct.unpack('>' + 'Q' * (len(raw) // 8), raw)
            metrics = _near(sequence, other)
            if metrics:
                matches.append({'method': 'near_clone', 'locator': row['locator'], 'source_sha256': row['source_sha256'], **metrics})
        return matches


def build_exclusion_index(root, index_path, excluded_roots=(), progress=None, included_roots=None):
    """Build a reference inventory by default; only explicit roots authorize exclusion."""
    root = Path(root).resolve(); index_path = Path(index_path)
    if included_roots is not None:
        if not included_roots:
            raise ValueError('Explicit exclusion roots must not be empty')
        for path in included_roots:
            if not Path(path).resolve().is_relative_to(root) or not Path(path).exists():
                raise ValueError('Exclusion roots must exist inside the workspace: ' + str(path))
    if index_path.exists():
        raise ValueError('Refusing to overwrite exclusion index: ' + str(index_path))
    index_path.parent.mkdir(parents=True, exist_ok=True)
    index = ExclusionIndex(index_path); db = index.connection
    db.executescript('''
        CREATE TABLE sources (id INTEGER PRIMARY KEY, locator TEXT NOT NULL, source_sha256 TEXT NOT NULL,
          token_sha256 TEXT NOT NULL, identifier_sha256 TEXT NOT NULL, token_count INTEGER NOT NULL, sequence BLOB);
        CREATE TABLE occurrences (locator TEXT PRIMARY KEY, source_id INTEGER, raw_sha256 TEXT, families TEXT);
        CREATE TABLE prefixes (hash BLOB, source_id INTEGER, PRIMARY KEY(hash, source_id)) WITHOUT ROWID;
        CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT);
        CREATE INDEX sources_exact ON sources(source_sha256);
        CREATE INDEX sources_token ON sources(token_sha256);
        CREATE INDEX sources_identifier ON sources(identifier_sha256);
    ''')
    errors = []; files = Counter(); roots = Counter(); families = defaultdict(Counter)
    family_hashes = defaultdict(set); seen = {}; occurrences = 0
    for locator, source, hints, raw_hash in iter_existing_sources(root, excluded_roots, errors, files, included_roots):
        source_hash = _sha(source)
        if source_hash not in seen:
            fp = fingerprint(source); sequence = _sequence(source)
            packed = zlib.compress(struct.pack('>' + 'Q' * len(sequence), *sequence)) if len(sequence) >= POLICY['near_min_tokens'] else b''
            key = db.execute('INSERT INTO sources(locator,source_sha256,token_sha256,identifier_sha256,token_count,sequence) VALUES(?,?,?,?,?,?)',
                             (locator, raw_hash, fp['token_sha256'], fp['identifier_sha256'], fp['token_count'], packed)).lastrowid
            seen[source_hash] = key
            if len(sequence) >= POLICY['near_min_tokens']:
                db.executemany('INSERT OR IGNORE INTO prefixes(hash,source_id) VALUES(?,?)', ((s, key) for s in _prefix(_shingles(sequence))))
        db.execute('INSERT INTO occurrences VALUES(?,?,?,?)', (locator, seen[source_hash], raw_hash, _json(hints)))
        occurrences += 1
        roots['/'.join(locator.split('/')[:2])] += 1
        for family in hints:
            families[family]['source_occurrences'] += 1; family_hashes[family].add(source_hash)
        if occurrences % 1000 == 0:
            db.commit()
            if progress:
                progress({'stage': 'index', 'source_occurrences': occurrences, 'unique_sources': len(seen)})
    coverage = {family: {'source_occurrences': families[family]['source_occurrences'], 'unique_sources': len(family_hashes[family])}
                for family in sorted(set(SMARTBUGS_FAMILIES) | set(families) | {'uninitialized_storage', 'historical_other'})}
    summary = {'root': str(root), 'scope_kind': 'explicit_exclusion' if included_roots is not None else 'reference_inventory',
               'included_roots': None if included_roots is None else [str(Path(p).resolve()) for p in included_roots],
               'source_occurrences': occurrences, 'unique_sources': len(seen),
               'files_scanned_by_extension': dict(files), 'source_occurrences_by_root': dict(sorted(roots.items())),
               'excluded_roots': [str(Path(p).resolve()) for p in excluded_roots],
               'excluded_directory_names': sorted(SKIP_DIRS) + ['.venv*', 'venv*'],
               'existing_family_coverage': coverage, 'errors': errors, 'policy': POLICY}
    db.execute('INSERT INTO metadata VALUES("summary",?)', (_json(summary),)); db.commit()
    return index


class _Groups:
    def __init__(self):
        self.parent = {}

    def find(self, key):
        self.parent.setdefault(key, key)
        if self.parent[key] != key:
            self.parent[key] = self.find(self.parent[key])
        return self.parent[key]

    def join(self, left, right):
        left, right = self.find(left), self.find(right)
        self.parent[max(left, right)] = min(left, right)


def _repository(url):
    parsed = urlparse(url)
    if parsed.scheme not in {'http', 'https'} or not parsed.hostname or not parsed.path.strip('/'):
        raise ValueError('A repository URL is required for provenance')
    path = parsed.path.strip('/')
    if parsed.hostname.lower() == 'github.com':
        path = '/'.join(path.split('/')[:2])
    return parsed.hostname.lower() + '/' + path.removesuffix('.git').lower()


def project_keys(row):
    """Use globally shared audited repository identities; never namespace by dataset."""
    urls = row.get('audited_repository_urls') or []
    urls = [urls] if isinstance(urls, str) else list(urls)
    project = str(row.get('project_id', '.'))
    if project.startswith(('https://', 'http://')):
        urls.append(project)
    keys = sorted({'repository:' + _repository(url) for url in urls if isinstance(url, str) and url.startswith(('https://', 'http://'))})
    return keys or ['dataset-project:' + _repository(row['repository_url']) + ':' + project]


def deduplicate_records(records, root, index, progress=None):
    """Return admitted rows, explicit exclusions, and deterministic split grouping.

    New-corpus clones remain separate source records (for findings/repair pairs)
    but must share a split. Existing-exposure exclusions are at source scope.
    """
    if index.summary().get('scope_kind') != 'explicit_exclusion':
        raise ValueError('Reference inventory cannot drive exclusions; explicitly approved roots are required')
    root = Path(root).resolve(); rows = []; rejected = []
    groups = _Groups(); clones = _Groups(); projects = {}; hash_owner = {}; sequences = {}; prefixes = defaultdict(set)
    ids = [row['id'] for row in records]
    if len(ids) != len(set(ids)):
        raise ValueError('Source manifest IDs must be unique')
    for original in sorted(records, key=lambda item: item['id']):
        row = dict(original); key = row['id']
        if not re.fullmatch(r'[a-fA-F0-9]{40}', str(row.get('revision', ''))):
            raise ValueError('Pinned full repository revision required: ' + key)
        identities = project_keys(row)
        project = 'project:' + _sha(_json(identities))
        path = (root / row['source_path']).resolve()
        if not path.is_relative_to(root):
            raise ValueError('Source path must remain inside workspace: ' + key)
        raw = path.read_bytes(); source = raw.decode('utf-8-sig', errors='replace'); fp = fingerprint(source)
        fp['source_sha256'] = _sha(raw)
        if any(row.get(field) and row[field] != fp['source_sha256'] for field in ('source_sha256', 'sha256')):
            raise ValueError('Source hash mismatch: ' + key)
        if row.get('variant_of') and row['variant_of'] not in ids:
            raise ValueError('Unknown variant parent: ' + row['variant_of'])
        row.update(fp, project_group=project, project_keys=identities)
        groups.find(key); clones.find(key)
        for identity in identities:
            if identity in projects:
                groups.join(key, projects[identity])
            projects[identity] = key
        if row.get('variant_of'):
            groups.join(key, row['variant_of']); clones.join(key, row['variant_of'])
        for column in ('source_sha256', 'token_sha256', 'identifier_sha256'):
            owner = hash_owner.get((column, fp[column]))
            if owner is not None:
                groups.join(key, owner); clones.join(key, owner)
            hash_owner[(column, fp[column])] = key
        sequence = _sequence(source); shingle_prefix = _prefix(_shingles(sequence)) if len(sequence) >= POLICY['near_min_tokens'] else []
        candidates = set().union(*(prefixes[s] for s in shingle_prefix)) if shingle_prefix else set()
        for other in sorted(candidates):
            if clones.find(other) != clones.find(key) and _near(sequence, sequences[other]):
                groups.join(key, other); clones.join(key, other)
        sequences[key] = sequence
        for shingle in shingle_prefix:
            prefixes[shingle].add(key)
        matches = index.matches(source)
        if fp['token_count'] == 0:
            rejected.append({**row, 'reason': 'invalid_source_no_tokens'})
        elif matches:
            rejected.append({**row, 'reason': 'existing_source_' + matches[0]['method'], 'existing_matches': matches})
        else:
            rows.append(row)
        if progress:
            progress({'stage': 'dedup', 'processed': len(rows) + len(rejected), 'admitted': len(rows), 'rejected': len(rejected)})
    members = defaultdict(list); clone_members = defaultdict(list)
    for key in ids:
        members[groups.find(key)].append(key); clone_members[clones.find(key)].append(key)
    for row in rows + rejected:
        row['split_group'] = _sha(_json(sorted(members[groups.find(row['id'])])))
        row['clone_group'] = _sha(_json(sorted(clone_members[clones.find(row['id'])])))
    summary = {'input_records': len(records), 'admitted_records': len(rows), 'rejected_records': len(rejected),
               'rejection_reasons': dict(Counter(row['reason'] for row in rejected)),
               'admitted_project_groups': len({row['project_group'] for row in rows}),
               'admitted_split_groups': len({row['split_group'] for row in rows}),
               'admitted_clone_groups': len({row['clone_group'] for row in rows}),
               'admitted_family_counts': dict(Counter(row.get('family', 'unassigned') for row in rows)), 'policy': POLICY}
    return rows, rejected, summary
