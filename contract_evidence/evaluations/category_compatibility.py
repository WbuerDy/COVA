"""Evaluation-only directional benchmark compatibility; never generation input."""
import hashlib
import json

REGISTRY_ID = 'directional-benchmark-category-v1'
DIRECTIONAL_PAIRS = frozenset({('SWC-112', 'SWC-105'), ('SWC-109', 'benchmark_other')})


def category_compatible(candidate_category, benchmark_category):
    return (isinstance(candidate_category, str) and bool(candidate_category)
            and isinstance(benchmark_category, str) and bool(benchmark_category)
            and (candidate_category == benchmark_category
                 or (candidate_category, benchmark_category) in DIRECTIONAL_PAIRS))


def registry_metadata():
    registry = dict(id=REGISTRY_ID, identity=True, directional_pairs=[dict(candidate_category=a, benchmark_category=b)
                    for a,b in sorted(DIRECTIONAL_PAIRS)])
    payload = json.dumps(registry, sort_keys=True, separators=(',', ':')).encode()
    return dict(registry=registry, sha256=hashlib.sha256(payload).hexdigest())
