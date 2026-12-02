"""Replay candidate construction on the frozen recovery pools, then score membership."""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from pathlib import Path
import json
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from contract_evidence.collection.category_candidates import build_category_candidates
from contract_evidence.collection.candidates import align_candidates

PARENT = ROOT / 'work/neural-recall90-20261117'
ARM = 'sft_recovery'
PRIOR = ROOT / 'work/candidate-positive-recall-20261118'


def checked_bytes(path, digest):
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != digest:
        raise ValueError(f'Changed input {path}')
    return raw


def generate(inputs):
    identifier, native_sha, pool_sha, raw_sha, shortlist = inputs
    native_cache = checked_bytes(PARENT / f'experiment-v2/native/{identifier}.json', native_sha)
    wrapper = json.loads(checked_bytes(PARENT / f'experiment-v3/pools/{ARM}/{identifier}.json', pool_sha))
    if wrapper['validation']['issues']:
        raise ValueError(f'Unvalidated candidate pool {identifier}')
    pool = wrapper['pool']
    row = dict(id=identifier, source_pool_sha256=pool_sha, native_sha256=native_sha,
                source_pool=f'work/neural-recall90-20261117/experiment-v3/pools/{ARM}/{identifier}.json',
                native=f'work/neural-recall90-20261117/experiment-v2/native/{identifier}.json')
    if shortlist:
        # The older aligned cache predates the original-report eligibility check.
        raw = json.loads(checked_bytes(PARENT / f'experiment-v2/inputs/{identifier}.json', raw_sha))
        native = align_candidates(raw)
        row['input_sha256'] = raw_sha
    else:
        native = json.loads(native_cache)
    row['categories'] = build_category_candidates(native, pool, shortlist=shortlist)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='New directory for candidates and comparison')
    parser.add_argument('--shortlist', action='store_true',
                        help='Compare evidence-review candidates against the frozen full family inventory')
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        raise FileExistsError(output)
    outputs = json.loads((PARENT/'experiment-v3/outputs-seal.json').read_text())['files']
    native = json.loads((PARENT/'experiment-v2/native-seal.json').read_text())['files']
    ids = json.loads((PARENT/'experiment-v3/config.json').read_text())['ids']
    with ProcessPoolExecutor(max_workers=4) as workers:
        rows = list(workers.map(generate, [(i, native[f'native/{i}.json'], outputs[f'pools/{ARM}/{i}.json'],
                                            native[f'inputs/{i}.json'], args.shortlist) for i in ids]))
    candidate_bytes = (json.dumps(rows, indent=2, ensure_ascii=False) + '\n').encode()
    prior = json.loads((PRIOR/'category-set-audit/coverage.json').read_text())
    truth = {r['id']:r for r in prior['contracts']}
    assert len(rows) == len(truth) == len(set(ids)) == 143 and set(ids) == set(truth)
    full = {}
    if args.shortlist:
        folder = PRIOR/'category-candidates'
        full_digest = json.loads((folder/'metrics.json').read_bytes())['candidate_artifact_sha256']
        full = {r['id']:r for r in json.loads(checked_bytes(folder/'candidates.json', full_digest))}
        assert set(full) == set(ids)
    else:
        family_map = json.loads((PRIOR/'attempt-2/policy.json').read_text())['predicted_family_map']
    counts, added, examples, sizes = Counter(), Counter(), [], []
    removed, lost = Counter(), []
    for r in rows:
        actual = truth[r['id']]['family']
        after = {c['family'] for c in r['categories']}
        if args.shortlist:
            baseline = full[r['id']]
            assert all(baseline[k] == r[k] for k in ('native_sha256','source_pool_sha256'))
            before = {c['family'] for c in baseline['categories']}
            assert after <= before, r['id']
        else:
            before = {c['family'] for c in r['categories'] if c['entry_ids']}
            expected_pool = {family_map.get(c,c) for c in truth[r['id']]['proposed_categories']}
            assert before == expected_pool and before <= after, r['id']
            assert (actual in before) == truth[r['id']]['candidate_family_present']
        for candidate in r['categories']:
            if not candidate['entry_ids']:
                assert candidate['source_sites']
        counts.update(samples=1,baseline_hits=int(actual in before),hits=int(actual in after),
                      baseline_families=len(before),families=len(after))
        added.update(after-before)
        removed.update(before-after)
        if actual in before and actual not in after:
            lost.append(dict(id=r['id'],family=actual))
        sizes.append(len(after))
        if actual not in before:
            examples.append(dict(id=r['id'],family=actual,recovered=actual in after))
    summary=dict(counts=dict(counts),new_memberships_by_family=added,previous_misses=examples,
                 largest_pool=max(sizes),family_count_distribution=dict(sorted(Counter(sizes).items())),
                 mean_families=sum(sizes)/len(rows),baseline_mean_families=counts['baseline_families']/len(rows),
                 candidate_artifact_sha256=sha256(candidate_bytes).hexdigest(),
                 generator_sha256=sha256((ROOT/'contract_evidence/collection/category_candidates.py').read_bytes()).hexdigest(),
                 baseline_annotation_agreement=counts['baseline_hits']/counts['baseline_families'],
                 annotation_agreement=counts['hits']/counts['families'],
                 unit='Distinct contract/family pairs. Every category outside the benchmark family map counts as its own label. Annotation agreement is not independently adjudicated multi-label precision.')
    if args.shortlist:
        sources = [*sorted((ROOT/'contract_evidence').rglob('*.py')), Path(__file__).resolve()]
        hashes = {p.relative_to(ROOT).as_posix():sha256(p.read_bytes()).hexdigest() for p in sources}
        summary.update(full_inventory_sha256=full_digest, removed_memberships_by_family=removed,
                       lost_annotations=lost,
                       project_python_sha256=sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest())
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as tmp:
        staged = Path(tmp)/'result'
        staged.mkdir()
        (staged/'candidates.json').write_bytes(candidate_bytes)
        (staged/'metrics.json').write_text(json.dumps(summary,indent=2) + '\n')
        staged.rename(output)
    print(json.dumps(summary))


if __name__=='__main__':
    main()
