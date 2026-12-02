"""Priority of established compiler observations under an external audit-report policy."""
from copy import deepcopy
import math
import re

from contract_evidence.collection.declaration_witnesses import _ranges, _intersect, _next_patch


CATEGORIES = ('SWC-102', 'SWC-103', 'SWC-108')
FEATURES = ('pragma_count', 'distinct_constraints', 'exact_constraints', 'caret_constraints',
            'ordered_constraints', 'alternative_constraints', 'oldest_major', 'oldest_minor', 'newest_minor',
            'concrete_contracts', 'abstract_contracts', 'interfaces', 'libraries', 'inherited_units',
            'functions', 'public_functions', 'external_functions', 'internal_functions', 'private_functions',
            'constructors', 'modifiers', 'events', 'state_declarations', 'implicit_state_declarations',
            'state_constants', 'mapping_declarations', 'payable_declarations')
_TOKEN = re.compile(r'''//[^\r\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|'''
                    r'[A-Za-z_$][A-Za-z0-9_$]*|\d+\.\d+\.\d+|\d+|>=|<=|\|\||=>|\S')
_VERSION = re.compile(r'(\d+)\.(\d+)\.(\d+)\Z')
_DECL = {'function', 'modifier', 'constructor', 'event', 'error', 'type', 'using', 'struct', 'enum',
         'import', 'pragma', 'fallback', 'receive'}
_VISIBILITY = {'public', 'internal', 'external', 'private'}


def tokens(source):
    out = []
    for item in _TOKEN.finditer(source):
        value = item.group()
        if not value.startswith(('//', '/*')):
            out.append('@literal' if value[:1] in {'"', "'"} else value)
    return out


def analyze(source):
    values = tokens(source)
    counts = dict.fromkeys(FEATURES, 0)
    constraints, versions = [], []
    depth, statement = 0, []
    for token in values:
        if token in {'{', ';'}:
            if depth == 0:
                if statement[:2] == ['pragma', 'solidity']:
                    expr = ''.join(statement[2:])
                    constraints.append(expr)
                    versions.extend(tuple(map(int, match.groups())) for t in statement[2:] if (match := _VERSION.fullmatch(t)))
                if token == '{':
                    kind = next((w for w in statement if w in {'interface', 'library', 'contract'}), None)
                    if kind:
                        name = {'interface':'interfaces', 'library':'libraries', 'contract':
                                'abstract_contracts' if 'abstract' in statement else 'concrete_contracts'}[kind]
                        counts[name] += 1
                        counts['inherited_units'] += 'is' in statement
            elif depth == 1 and statement:
                first = statement[0]
                if first == 'function':
                    counts['functions'] += 1
                    # Visibility nested inside a function-typed argument is not the function visibility.
                    nesting = 0
                    for word in statement[1:]:
                        if word == '(':
                            nesting += 1
                        elif word == ')':
                            nesting = max(nesting - 1, 0)
                        elif not nesting and word in _VISIBILITY:
                            counts[word + '_functions'] += 1
                            break
                if first in {'constructor', 'modifier', 'event'}:
                    counts[{'constructor':'constructors', 'modifier':'modifiers', 'event':'events'}[first]] += 1
                if token == ';' and first not in _DECL and len(statement) >= 2:
                    counts['state_declarations'] += 1
                    counts['implicit_state_declarations'] += not _VISIBILITY.intersection(statement)
                    counts['state_constants'] += 'constant' in statement or 'immutable' in statement
                    counts['mapping_declarations'] += first == 'mapping'
                counts['payable_declarations'] += 'payable' in statement
            statement = []
            depth += token == '{'
        elif token == '}':
            depth = max(depth - 1, 0)
            statement = []
        elif depth <= 1:
            statement.append(token)
    counts['pragma_count'] = len(constraints)
    counts['distinct_constraints'] = len(set(constraints))
    counts['exact_constraints'] = sum(bool(re.fullmatch(r'=?\d+\.\d+\.\d+', s)) for s in constraints)
    counts['caret_constraints'] = sum('^' in s or '~' in s for s in constraints)
    counts['ordered_constraints'] = sum('>' in s or '<' in s for s in constraints)
    counts['alternative_constraints'] = sum('||' in s for s in constraints)
    if versions:
        counts['oldest_major'], counts['oldest_minor'], _ = min(versions)
        counts['newest_minor'] = max(versions)[1]
    allowed = [((0, 0, 0), None)] if constraints else []
    for expr in constraints:
        parsed = _ranges(expr) or []
        allowed = list({intersection for a in allowed for b in parsed if (intersection := _intersect(a,b))})
    floor = {lo for lo, _ in allowed}
    floating = len(floor) > 1 or any(hi is None or _next_patch(lo) < hi for lo, hi in allowed)
    eligible = {'SWC-102': bool(constraints), 'SWC-103': bool(floating and counts['concrete_contracts']),
                'SWC-108': bool(counts['implicit_state_declarations'])}
    return [math.log1p(counts[k]) for k in FEATURES], eligible


def feature_vector(source):
    return analyze(source)[0]


def probability(values, model):
    score = model['intercept'] + sum(w * (value - avg) / scale for value, w, avg, scale in
                                     zip(values, model['weights'], model['mean'], model['scale'], strict=True))
    return 1. / (1. + math.exp(-max(-40., min(40., score))))


def prioritize(raw, report, artifact):
    """Return the principal report and preserve all secondary findings with their original citations."""
    active = {k: m for k, m in artifact['models'].items()
              if k in CATEGORIES and k in report['retained'] and m.get('accepted') is True}
    result = deepcopy(report)
    if not active:
        return result
    if artifact['features'] != list(FEATURES):
        raise ValueError('Incompatible priority feature schema')
    values, eligible = analyze(raw['source'])
    for category, model in active.items():
        if not eligible[category]:
            continue
        score = probability(values, model)
        if score < model['threshold']:
            result.setdefault('secondary_findings', {})[category] = result['findings'].pop(category)
            result['retained'].remove(category)
            result.setdefault('unconfirmed', []).append(category)
            result.setdefault('compiler_priority', {})[category] = dict(probability=score, threshold=model['threshold'])
    return result
