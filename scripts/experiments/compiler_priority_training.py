"""Train an audit-mention prioritizer outside a source-deduplicated benchmark."""
import argparse
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import zlib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from contract_evidence.evidence.model.compiler_priority import CATEGORIES, FEATURES, analyze, probability, tokens


_LANGUAGE = set('pragma solidity abstract interface library contract is struct enum function constructor '
                'modifier event fallback receive returns return if else for while do break continue '
                'public private external internal payable pure view virtual override address uint int bool '
                'bytes string memory calldata storage mapping constant immutable new delete emit throw '
                'revert require assert try catch import using assembly true false'.split())
_IDENT = re.compile(r'[a-zA-Z_$][a-zA-Z0-9_$]*\Z')
_TYPE = re.compile(r'(?:u?int|bytes)\d+\Z')
_MASK = (1 << 64) - 1


def digest(data):
    return sha256(data).hexdigest()


@lru_cache(maxsize=32768)
def _token_hash(token):
    return zlib.crc32(token.encode()) + 1


def _fingerprints(values, width, window):
    if len(values) < width:
        return frozenset()
    base = 1000003
    power = pow(base, width - 1, 1 << 64)
    code = 0
    minima, chosen = deque(), set()
    for index, value in enumerate(values):
        if index >= width:
            code = (code - values[index-width] * power) & _MASK
        code = (code * base + value) & _MASK
        if index < width - 1:
            continue
        while minima and minima[-1][1] >= code:
            minima.pop()
        minima.append((index, code))
        while minima[0][0] <= index - window:
            minima.popleft()
        if index >= width + window - 2:
            chosen.add(minima[0][1])
    if minima:
        chosen.add(minima[0][1])
    return frozenset(chosen)


@dataclass(frozen=True)
class Signature:
    exact: str
    names: frozenset
    short: frozenset
    long: frozenset


def signatures(source):
    seq = tokens(source)
    names = frozenset(seq[i+1] for i in range(len(seq)-1) if seq[i] == 'contract' and _IDENT.fullmatch(seq[i+1]))
    normalized = [_token_hash('id' if _IDENT.fullmatch(t) and t not in _LANGUAGE and not _TYPE.fullmatch(t) else t)
                  for t in seq]
    return Signature(digest(' '.join(seq).encode()), names, _fingerprints(normalized, 13, 10),
                     _fingerprints(normalized, 96, 16))


def overlaps(first, second):
    if first.exact == second.exact or first.names & second.names:
        return True
    if len(first.long & second.long) >= 2:
        return True
    n = min(len(first.short), len(second.short))
    return n >= 8 and len(first.short & second.short) >= 0.75 * n


class Index:
    def __init__(self, entries):
        self.exact, self.names, self.long, self.short = (defaultdict(set) for _ in range(4))
        self.info = {}
        for key, sig in entries:
            self.info[key] = sig
            self.exact[sig.exact].add(key)
            for x in sig.names:
                self.names[x].add(key)
            for x in sig.long:
                self.long[x].add(key)
            for x in sig.short:
                self.short[x].add(key)

    def match(self, sig):
        if self.exact.get(sig.exact):
            return 'normalized_exact'
        if any(x in self.names for x in sig.names):
            return 'same_contract_name'
        matches = Counter(key for x in sig.long for key in self.long.get(x, ()))
        if any(n >= 2 for n in matches.values()):
            return 'long_contiguous_clone'
        if len(sig.short) >= 8:
            counts = Counter(key for x in sig.short for key in self.short.get(x, ()))
            for key, count in counts.items():
                small = min(len(sig.short), len(self.info[key].short))
                if small >= 8 and count >= 0.75 * small:
                    return 'near_clone_or_containment'
        return None


def _annotations(upstream):
    base = upstream / 'DAppSCAN-source'
    rows = []
    for annotation in sorted((base/'SWCsource').rglob('*.json')):
        raw = annotation.read_bytes()
        data = json.loads(raw)
        path = Path(data['filePath'])
        if path.parts[:2] != ('DAppSCAN-source', 'contracts') or '..' in path.parts:
            raise ValueError('Invalid upstream source path')
        group = path.parts[2]
        if group != annotation.relative_to(base/'SWCsource').parts[0]:
            raise ValueError('Inconsistent upstream audit identity')
        source_path = upstream / path
        if not source_path.is_file():
            continue
        labels = {match.group() for item in data['SWCs'] if (match := re.match(r'SWC-\d{3}', item['category']))}
        rows.append(dict(group=group, path=path.as_posix(), labels=sorted(labels),
                         label_sha256=digest(raw), source_sha256=digest(source_path.read_bytes())))
    return rows


def _protected(candidates):
    rows = json.loads(candidates.read_bytes())
    sources = []
    for row in rows:
        raw = (ROOT / row['input']).read_bytes()
        if digest(raw) != row['input_sha256']:
            raise ValueError('Benchmark source input seal mismatch')
        sample = json.loads(raw)
        for source in [sample['source'], *sample.get('dependencies', {}).values()]:
            sources.append(signatures(source))
    return sources


def _project_filter(upstream, rows, heldout):
    index = Index(enumerate(heldout))
    seen, hits, matched, project_hashes = {}, {}, set(), {}
    for group in sorted({r['group'] for r in rows}):
        reasons, files = Counter(), []
        for f in sorted((upstream/'DAppSCAN-source/contracts'/group).rglob('*.sol')):
            data = f.read_bytes()
            code = digest(data)
            files.append((f.relative_to(upstream).as_posix(), code))
            if code not in seen:
                sig = signatures(data.decode(errors='replace'))
                seen[code] = (sig.exact, index.match(sig))
            exact, reason = seen[code]
            matched.update(index.exact.get(exact, ()))
            if reason:
                reasons[reason] += 1
        if reasons:
            hits[group] = dict(reasons)
        project_hashes[group] = digest(json.dumps(files, separators=(',', ':')).encode())
    if len(matched) != len(heldout):
        raise ValueError(f'Only {len(matched)} of {len(heldout)} protected snapshots located in upstream audit groups')
    return hits, project_hashes


def _bucket(group):
    n = int(digest(('compiler-priority-split-v1/' + group).encode())[:16], 16) % 5
    return {0:'validation', 1:'calibration'}.get(n, 'fit')


def _partition(upstream, rows, excluded):
    remaining = [r for r in rows if r['group'] not in excluded]
    # Across external partitions, also protect the annotated sources of higher
    # priority partitions against clones anywhere in a lower-priority audit group.
    references = []
    cache = {}
    for split in ('validation', 'calibration', 'fit'):
        selected = [r for r in remaining if _bucket(r['group']) == split]
        blocked = set()
        if references:
            index = Index(enumerate(references))
            for group in sorted({row['group'] for row in selected}):
                for p in (upstream/'DAppSCAN-source/contracts'/group).rglob('*.sol'):
                    b = p.read_bytes()
                    key = digest(b)
                    if key not in cache:
                        cache[key] = signatures(b.decode(errors='replace'))
                    if reason := index.match(cache[key]):
                        blocked.add(group)
                        excluded[group] = {'across_external_splits': reason}
                        break
        next_references = []
        for row in selected:
            if row['group'] in blocked:
                continue
            source = (upstream / row['path']).read_text(errors='replace')
            row['split'] = split
            values, eligible = analyze(source)
            row['values'], row['eligible'] = values, eligible
            if split != 'fit':
                next_references.append(signatures(source))
        references.extend(next_references)
    return [r for r in remaining if 'split' in r]


def _fit(rows, category):
    import numpy as np
    x = np.asarray([r['values'] for r in rows], dtype=float)
    y = np.asarray([category in r['labels'] for r in rows], dtype=float)
    groups = Counter(r['group'] for r in rows)
    w = np.array([1 / groups[r['group']] for r in rows])
    mean = np.average(x, axis=0, weights=w)
    scale = np.maximum(0.25, np.sqrt(np.average((x-mean)**2, axis=0, weights=w)))
    x = np.column_stack((np.ones(len(x)), (x-mean)/scale))
    b = np.zeros(x.shape[1])
    regularization = np.diag([0.] + [2.] * (x.shape[1]-1))
    for _ in range(30):
        probs = 1/(1+np.exp(-np.clip(x@b, -40, 40)))
        gradient = x.T@(w*(probs-y)) + regularization@b
        hessian = x.T@((w*probs*(1-probs))[:, None]*x) + regularization
        step = np.linalg.solve(hessian, gradient)
        b -= step
        if max(abs(step)) < 1e-7:
            break
    return dict(intercept=float(b[0]), weights=b[1:].tolist(), mean=mean.tolist(), scale=scale.tolist())


def _metrics(rows, category, scores, threshold):
    y = [category in r['labels'] for r in rows]
    positives = sum(y)
    tp = sum(actual and score >= threshold for score, actual in zip(scores, y))
    predicted = sum(score >= threshold for score in scores)
    ap, prior_recall = 0., 0.
    for cut in sorted(set(scores), reverse=True):
        hits = sum(actual and score >= cut for score, actual in zip(scores, y))
        selected = sum(score >= cut for score in scores)
        recall = hits / max(1, positives)
        ap += (recall - prior_recall) * hits / selected
        prior_recall = recall
    return dict(rows=len(y), positive_groups=len({r['group'] for r in rows if category in r['labels']}),
                positives=positives, principal=predicted, true_positive=tp, precision=tp/max(1,predicted),
                recall=tp/max(1,positives), f1=2*tp/max(1,positives+predicted), average_precision=ap,
                brier=sum((s-a)**2 for s,a in zip(scores,y))/max(1,len(y)))


def _experiment(rows, category):
    splits = {s:[r for r in rows if r['split']==s and r['eligible'][category]] for s in ('fit','calibration','validation')}
    summary = {s:dict(rows=len(part), positives=sum(category in r['labels'] for r in part),
                      positive_groups=len({r['group'] for r in part if category in r['labels']}),
                      excluded_positive_by_eligibility=sum(category in r['labels'] and not r['eligible'][category]
                                                           for r in rows if r['split']==s)) for s,part in splits.items()}
    fit, cal, val = (splits[s] for s in ('fit','calibration','validation'))
    if (summary['fit']['positive_groups'] < 2 or summary['fit']['positives'] == len(fit)):
        return dict(accepted=False, reason='insufficient_fit_class_support', support=summary)
    model = _fit(fit, category)
    cal_scores = [probability(r['values'], model) for r in cal]
    choices = []
    for threshold in [0., *sorted(set(cal_scores))]:
        metrics = _metrics(cal,category,cal_scores,threshold)
        if metrics['recall'] >= .80:
            choices.append((metrics['f1'],metrics['recall'],-threshold,threshold))
    threshold = max(choices)[3] if choices else 0.
    val_scores = [probability(r['values'], model) for r in val]
    prior = summary['fit']['positives'] / len(fit)
    baseline = _metrics(val, category, [prior]*len(val), 0.)
    evaluation = _metrics(val, category, val_scores, threshold)
    calibrated = _metrics(cal, category, cal_scores, threshold)
    enough = all(summary[s]['positive_groups']>=n for s,n in [('fit',5),('calibration',3),('validation',5)])
    accepted = (enough and evaluation['recall'] >= .80 and evaluation['principal'] < len(val)
                and evaluation['precision'] > baseline['precision'] and evaluation['f1'] > baseline['f1']
                and evaluation['average_precision'] > baseline['average_precision']
                and evaluation['brier'] <= baseline['brier'])
    return dict(model, threshold=threshold, accepted=accepted, support=summary, calibration=calibrated,
                validation=evaluation, report_all=baseline,
                reason='validated' if accepted else 'insufficient_group_support' if not enough else 'validation_gate_failed')


def train(args):
    rows = _annotations(args.upstream)
    protected = _protected(args.candidates)
    exclusions, hashes = _project_filter(args.upstream, rows, protected)
    benchmark_groups = len(exclusions)
    selected = _partition(args.upstream, rows, exclusions)
    models = {c:_experiment(selected,c) for c in CATEGORIES}
    artifact = dict(schema='compiler-priority-v1', features=list(FEATURES), models=models,
        source_view='comment-free, identifier-independent declaration features; one annotated upstream Solidity file',
        benchmark_snapshots=len(protected), annotated_upstream_files=len(rows), annotated_upstream_groups=len(hashes),
        benchmark_related_groups_excluded=benchmark_groups, split_related_groups_excluded=len(exclusions)-benchmark_groups,
        heldout_design='audit-group SHA-256 split into fit/calibration/validation (3/1/1); clone-related whole groups excluded',
        gate='fit/cal/val positive groups >=5/3/5; calibration recall >=80%; held-out recall >=80%, higher precision, F1 and average precision, Brier <= fit-prevalence baseline')
    audit = dict(benchmark_candidates_sha256=digest(args.candidates.read_bytes()),
                 protected_normalized_digests=[s.exact for s in protected], group_project_sha256=hashes,
                 exclusions=exclusions, annotations=[{k:v for k,v in r.items() if k not in ('eligible','values')} for r in rows],
                 trained_code_sha256=digest(Path(__file__).read_bytes()),
                 feature_code_sha256=digest((ROOT/'contract_evidence/evidence/model/compiler_priority.py').read_bytes()))
    args.output.mkdir(parents=True, exist_ok=True)
    for name, obj in [('artifact.json',artifact),('training-audit.json',audit)]:
        data=json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+'\n'
        path=args.output/name
        if path.exists() and path.read_text()!=data:
            raise ValueError(f'Existing {path} differs')
        path.write_text(data)
    print(json.dumps({k:{f:v[f] for f in ('accepted','reason','support')} for k,v in models.items()},indent=2))


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--upstream',type=Path,required=True)
    p.add_argument('--candidates',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    train(p.parse_args())
