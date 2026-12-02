"""Partition a compact, source-mapped Solidity file by declaration-bound state use."""
from bisect import bisect_left, bisect_right
from collections import Counter
from math import ceil


def _position(node):
    return node['line'], node['id']


def _internal_calls(node):
    return node.get('internal_calls', node.get('calls', ()))


def _scopes(view, coordinates):
    functions = sorted((f for f in view['functions'] if f.get('visible', True)), key=_position)
    modifiers = sorted((m for m in view['modifiers'] if m.get('visible', True)), key=_position)
    by_id = {node['id']: node for node in functions + modifiers}
    scope_lines = {
        aid: set(coordinates[bisect_left(coordinates, node['line']):
                             bisect_right(coordinates, node['end_line'])])
        for aid, node in by_id.items()
    }

    def make(root):
        # Carry the entry, its one-hop in-file callees, and the guards on each.
        scope = {root['id']} | (set(_internal_calls(root)) & by_id.keys())
        guards = {mid for aid in scope for mid in by_id[aid].get('modifiers', ()) if mid in by_id}
        # The internal check called by a modifier is part of its implementation.
        scoped = scope | guards | {cid for mid in guards for cid in _internal_calls(by_id[mid])
                                   if cid in by_id}
        return dict(root=root, scopes=scoped,
                    lines=set().union(*(scope_lines[aid] for aid in scoped)),
                    reads={sid for aid in scoped for sid in by_id[aid].get('reads', ())},
                    writes={sid for aid in scoped for sid in by_id[aid].get('writes', ())})

    entries = [f for f in functions if f.get('visibility') in ('public', 'external') or
               f.get('kind') in ('constructor', 'fallback', 'receive')]
    units = [make(f) for f in entries]
    covered = {aid for u in units for aid in u['scopes']}
    # Remaining implementations (e.g. an abstract library containing only internals)
    # are still evidence. Prefer callers over their helper when assigning roots.
    other = [f for f in functions + modifiers if f['id'] not in covered]
    referenced = {cid for f in other for cid in [*_internal_calls(f), *f.get('modifiers', ())]}
    for f in sorted(other, key=lambda node: (node['id'] in referenced, _position(node))):
        if f['id'] not in covered:
            unit = make(f)
            units.append(unit)
            covered.update(unit['scopes'])
    units.sort(key=lambda u: _position(u['root']))

    if units:
        # Declarations, pragmas and braces belong to the file too. Attach each
        # remaining source line once, to its nearest rooted unit in source order.
        unowned = set(coordinates) - set().union(*(u['lines'] for u in units))
        starts = [u['root']['line'] for u in units]
        for line in unowned:
            after = bisect_left(starts, line)
            nearest = min({max(0, after-1), min(after, len(starts)-1)},
                          key=lambda i: (abs(starts[i]-line), i))
            units[nearest]['lines'].add(line)
    return units


def _partition(units, count, total_lines, target):
    """Group shared definitions/uses and callees, balancing actual distinct source lines."""
    features = [u['reads'] | u['writes'] for u in units]
    state_frequency = Counter(sid for state in features for sid in state)
    scope_frequency = Counter(aid for unit in units for aid in unit['scopes'])

    def affinity(a, b):
        shared_access = features[a] & features[b]
        writes = units[a]['writes'] | units[b]['writes']
        state_score = sum((2 if sid in writes else 1) / state_frequency[sid]
                          for sid in sorted(shared_access))
        # Downweight ubiquitous state and common guard definitions through their
        # incidence counts. Cross-file numeric offsets never enter the weights.
        return state_score + sum(1 / scope_frequency[aid]
                                 for aid in sorted(units[a]['scopes'] & units[b]['scopes']))

    remaining = set(range(len(units)))
    groups, footprints = [], []
    # Each new seed takes a large implementation weakly related to existing seeds.
    best_link = [0.0] * len(units)
    for _ in range(count):
        seed = min(remaining, key=lambda i: (best_link[i], -len(units[i]['lines']), i))
        groups.append([seed])
        footprints.append(set(units[seed]['lines']))
        remaining.remove(seed)
        for i in remaining:
            best_link[i] = max(best_link[i], affinity(seed, i))

    links = {i:[affinity(i, g[0]) for g in groups] for i in remaining}
    budget = ceil(max(200, target, total_lines / count))
    while remaining:
        i = min(remaining, key=lambda idx: (-max(links[idx]), -len(units[idx]['lines']), idx))
        sizes = [len(body | units[i]['lines']) for body in footprints]
        group = min(range(count), key=lambda g: (
            max(0, sizes[g] - budget), -links[i][g], sizes[g], g))
        groups[group].append(i)
        footprints[group].update(units[i]['lines'])
        remaining.remove(i)
        for j in remaining:
            links[j][group] = max(links[j][group], affinity(j, i))
    return [footprints[g] for g in sorted(range(count), key=lambda g: min(groups[g]))]


def _skeleton(view, body, lines):
    owners = {c['id']:c.get('name', '') for c in view['contracts']}
    summaries = {s['id']:s['text'] for s in view.get('summaries', ()) if 'id' in s}

    def signature(node):
        owner = owners.get(node.get('contract_id'))
        text = ' '.join(str(node.get('signature') or node.get('name', '')).split())
        return f'{text} ({owner})' if owner else text

    def guard(node):
        if node.get('contract_id') in summaries:
            return signature(node)
        summary = node.get('summary')
        if not summary and node.get('visible', True):
            # Boundary lines can also contain unrelated declarations. The
            # intervening lines are entirely within the compiler's guard span.
            interior = ' '.join(lines[n].strip() for n in range(node['line']+1, node['end_line'])
                                if n in lines)
            summary = interior if len(interior) <= 220 else interior[:220] + '…'
        if summary:
            return signature(node) + ' — ' + ' '.join(summary.split())
        return signature(node)

    def other_entry(node):
        if node.get('visibility') not in ('public', 'external') and node.get('kind') not in ('constructor', 'fallback', 'receive'):
            return False
        if node.get('signature') and node['signature'] in summaries.get(node.get('contract_id'), ''):
            return False
        return not node.get('visible', True) or node['line'] not in body or node['end_line'] not in body

    categories = [
        ('Contracts', [signature(c) for c in view['contracts']
                       if signature(c) not in summaries.get(c['id'], '')]),
        ('State', [signature(v) for v in view['states']]),
        ('Modifiers', [guard(m) for m in view['modifiers']]),
        ('Other entries', [signature(f) for f in sorted(view['functions'], key=_position) if other_entry(f)]),
        ('Folded declarations', [' '.join(s['text'].split()) for s in view.get('summaries', ())]),
    ]
    categories = [(label, entries) for label, entries in categories if entries]
    # All declarations fit even when the file has more identifiers than the
    # 15-line skeleton budget: pack adjacent signatures horizontally.
    if not categories:
        return ''
    lengths = [sum(len(s)+3 for s in items) for _, items in categories]
    allotment = [1] * len(categories)
    while sum(allotment) < 15:
        eligible = [i for i, (_, items) in enumerate(categories)
                    if allotment[i] < len(items) and lengths[i] > 150*allotment[i]]
        if not eligible:
            break
        i = max(eligible, key=lambda i: lengths[i]/allotment[i])
        allotment[i] += 1
    rows = []
    for (label, items), parts in zip(categories, allotment):
        for k in range(parts):
            chunk = items[k*len(items)//parts:(k+1)*len(items)//parts]
            rows.append(f"[{label}] " + ' | '.join(chunk))
    return '\n'.join(rows)


def build_modules(view, threshold=250, target_lines=150):
    """Return source-only bodies with original coordinates and a separate non-citable skeleton.

    The 120–200-line body budget is soft; no function or guard is truncated to
    force a fit. A long file with only one indivisible unit has just one body.
    """
    if threshold <= 0 or target_lines <= 0:
        raise ValueError('Module line budgets must be positive')
    lines = {int(line): text for line, text in view['lines'].items()}
    if len(lines) != len(view['lines']) or any(line <= 0 for line in lines):
        raise ValueError('Expected distinct positive source line numbers')
    coordinates = sorted(lines)
    long_file = len(coordinates) > threshold
    groups = [set(coordinates)]
    if long_file:
        units = _scopes(view, coordinates)
        count = min(4, len(units), max(2, ceil(len(coordinates)/target_lines)))
        if count > 1:
            groups = _partition(units, count, len(coordinates), target_lines)
    mode = 'coupled' if long_file else 'single'
    modules = []
    for group in groups:
        body_lines = sorted(group)
        skeleton = _skeleton(view, group, lines)
        modules.append(dict(
            mode=mode, body_lines=body_lines,
            body_text='\n'.join(f'{n} | {lines[n]}' for n in body_lines),
            skeleton=skeleton, stats={
                'body_line_count': len(body_lines), 'retained_source_lines': len(coordinates),
                'target_lines': target_lines, 'over_200_lines': len(body_lines) > 200,
                'indivisible': long_file and len(groups) == 1,
                'skeleton_lines': len(skeleton.splitlines()),
            },
        ))
    return modules
