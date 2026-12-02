"""Allocate distinct eligible contracts to primary strata. Replays from screening.csv."""
import csv
import hashlib
from pathlib import Path
from collections import Counter
import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp
from scipy.sparse import lil_matrix

FAMILIES = ('access_control', 'arithmetic', 'bad_randomness', 'denial_of_service', 'front_running',
            'reentrancy', 'short_addresses', 'time_manipulation', 'unchecked_low_level_calls')


def select(records, size=200):
    eligible = sorted((r for r in records if r['eligible'] == 'yes'), key=lambda r: r['upstream_sha256'])
    n = min(size, len(eligible))
    choices = [(i, f) for i, r in enumerate(eligible) for f in r['families'].split('|')]
    seats = [(f, j) for f in FAMILIES for j in range(1, 1+min(n, sum(t == f for _, t in choices)))]
    projects = sorted({r['source_group'] for r in eligible})
    first_seat = len(choices)
    first_project = first_seat + len(seats)
    total_vars = first_project + len(projects)
    rows = 1 + len(eligible) + len(FAMILIES) + len(projects)
    matrix = lil_matrix((rows, total_vars))
    lower = np.full(rows, -np.inf)
    upper = np.ones(rows)
    lower[0] = upper[0] = n
    first_family_row = 1 + len(eligible)
    first_project_row = first_family_row + len(FAMILIES)
    objective = np.zeros(total_vars)
    for k, (i, family) in enumerate(choices):
        entry = eligible[i]
        matrix[0, k] = matrix[1+i, k] = 1
        matrix[first_family_row + FAMILIES.index(family), k] = 1
        matrix[first_project_row + projects.index(entry['source_group']), k] = -1
        # Stable, score-independent tie breaker. Extra known labels remain in the gold.
        key = (entry['upstream_sha256'] + family).encode()
        tie = int(hashlib.sha256(key).hexdigest()[:8], 16) / (2**32)
        objective[k] = int(entry['source_priority']) * .001 + tie * .000001
    for k, (family, j) in enumerate(seats, first_seat):
        row = first_family_row + FAMILIES.index(family)
        matrix[row, k] = -1
        lower[row] = upper[row] = 0
        objective[k] = 2*j-1  # The cost of assigning m contracts is m squared.
    for k in range(len(projects)):
        matrix[first_project_row+k, first_project+k] = 1
        upper[first_project_row+k] = 0
        objective[first_project+k] = -0.7 / len(projects)
    result = milp(c=objective, integrality=np.ones(total_vars), bounds=Bounds(0, 1),
                  constraints=LinearConstraint(matrix.tocsr(), lower, upper),
                  options={'mip_rel_gap': 0})
    if not result.success:
        raise RuntimeError(result.message)
    return {eligible[i]['upstream_sha256']: f for k, (i, f) in enumerate(choices) if result.x[k] > .5}


def select_capped(index, limit=22):
    """Maximize known-label coverage, then roster size, with a hard per-family cap."""
    eligible = sorted(index, key=lambda r:r['upstream_sha256'])
    n = len(eligible)
    matrix = np.array([[int(f in r['families'].split('|')) for r in eligible] for f in FAMILIES])
    # One lost positive pair costs more than all possible gains in contract count.
    pair_count = matrix.sum(axis=0)
    tie = np.array([int(r['upstream_sha256'][:8],16)/2**32 for r in eligible])
    priority = {'historical_audit':0,'maintainer_confirmed':0,'author_fixture':1,'paired_fixture':1,
                'historical_reimplementation':2,'author_fixture_unverified_control':3,'published_injection':4}
    quality = np.array([priority[r['source_layer']] for r in eligible])
    result = milp(c=-(n+1)*pair_count-1+(quality+tie/(n+1))/(5*n+1), integrality=np.ones(n),
                  bounds=Bounds(0,1), constraints=LinearConstraint(matrix, 0, limit),
                  options={'mip_rel_gap':0})
    if not result.success:
        raise RuntimeError(result.message)
    return [r for r, v in zip(eligible,result.x) if v>.5]


if __name__ == '__main__':
    base = Path(__file__).resolve().parent
    with (base / 'screening.csv').open(newline='') as stream:
        chosen = select(list(csv.DictReader(stream)))
    with (base / 'index.csv').open(newline='') as stream:
        index = list(csv.DictReader(stream))
        observed = {r['upstream_sha256']: r['assigned_family'] for r in index}
    if chosen != observed:
        raise ValueError('Allocation differs from frozen index')
    with (base/'quota-panel.csv').open(newline='') as stream:
        panel = list(csv.DictReader(stream))
    if select_capped(index) != panel:
        raise ValueError('Quota panel differs from frozen index')
    print(len(chosen), dict(sorted(Counter(chosen.values()).items())))
