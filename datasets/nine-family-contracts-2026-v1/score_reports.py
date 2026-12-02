"""Score a sealed ELSA report against the full roster or its quota panel."""
import argparse
from collections import Counter, defaultdict
import importlib.util
import json
from pathlib import Path
from verify import BASE, ROOT, FAMILIES, check, csvrows, digest, jsonl, require


def score(reports_path, seal_path, quota=False):
    check()
    blind_path = BASE/'blind/source-records.json'
    blind = {r['id']:r for r in json.loads(blind_path.read_bytes())}
    spec = importlib.util.spec_from_file_location('elsa_published_projection', ROOT/'work/audit-evidence-20261121/score.py')
    projection = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(projection)
    reports = projection.index(json.loads(reports_path.read_bytes()), 'published reports')
    seal = json.loads(seal_path.read_bytes())
    require(seal['reports_sha256'] == digest(reports_path.read_bytes()) and
            seal['source_records_sha256'] == digest(blind_path.read_bytes()) and
            seal.get('cases',seal.get('contracts')) == len(blind) and set(blind) == set(reports),
            'Prediction seal, source roster or report IDs disagree')
    selected = {r['id'] for r in csvrows(BASE / ('quota-panel.csv' if quota else 'index.csv'))}
    links = {r['dataset_id']:r['neutral_id'] for r in json.loads((BASE/'evaluation-bindings.json').read_bytes())}
    locations = defaultdict(list)
    for loc in csvrows(BASE/'locations.csv'):
        locations[(loc['id'],loc['family'])].append((int(loc['start']),int(loc['end'])))
    strata = defaultdict(lambda: defaultdict(Counter))
    for r in jsonl(BASE/'contracts.jsonl'):
        cid = r['id']
        if cid not in selected:
            continue
        bid = links[cid]
        observed = projection.collect(reports[bid],blind[bid])['families']
        lo,hi = r['declaration_lines']
        for f in r['target_families']:
            lines = observed.get(f,set())
            spans = locations[(cid,f)]
            for subset in ['all',r['source_layer']]+(['without_timestamp_unlock']
                    if r['label_scope'] != 'publisher_timestamp_dependency_template' else []):
                counts = strata[subset][f]
                counts['positive_contracts'] += 1
                counts['file_hits'] += f in observed
                counts['named_contract_hits'] += any(lo <= x <= hi for x in lines)
                counts['evidence_range_hits'] += any(a <= x <= b for a,b in spans for x in lines)
    result = {}
    for layer, families in sorted(strata.items()):
        result[layer] = {}
        for f in FAMILIES:
            v = families[f]
            n = v['positive_contracts']
            result[layer][f] = {'positive_contracts':n, **{k:{'hits':v[k],'recall':v[k]/n if n else None}
                 for k in ('file_hits','named_contract_hits','evidence_range_hits')}}
    return dict(contracts=len(selected),reports_sha256=seal['reports_sha256'],blind_sha256=seal['source_records_sha256'],
                stratum='quota-panel' if quota else 'full',positive_label_recall=result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reports', required=True, type=Path)
    parser.add_argument('--prediction-seal', required=True, type=Path)
    parser.add_argument('--quota-panel', action='store_true')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    scores = score(args.reports,args.prediction_seal,args.quota_panel)
    args.output.write_text(json.dumps(scores,ensure_ascii=False,indent=2)+'\n')
