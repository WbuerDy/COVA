"""Validate published bindings, labels and compiler inputs. Optionally repeat offline compilation."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import date
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess

BASE = Path(__file__).resolve().parent
ROOT = BASE.parents[1]
FAMILIES = ('access_control', 'arithmetic', 'bad_randomness', 'denial_of_service', 'front_running',
            'reentrancy', 'short_addresses', 'time_manipulation', 'unchecked_low_level_calls')


def require(cond, message):
    if not cond:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def jsonl(path):
    return [json.loads(line) for line in path.read_bytes().splitlines() if line]


def csvrows(path):
    with path.open(newline='') as stream:
        return list(csv.DictReader(stream))


def compile_one(record, exe):
    cid = record['id']
    request = gzip.decompress((BASE / record['input_file']).read_bytes())
    proc = subprocess.run([str(exe), '--standard-json'], input=request, capture_output=True,
                          check=True, timeout=120)
    body = json.loads(proc.stdout[proc.stdout.index(b'{'):])
    errors = [x.get('message') for x in body.get('errors', []) if x['severity'] == 'error']
    require(not errors, f'{cid} compiler errors {errors}')
    unit, name = record['source_unit'], record['contract_name']
    ast = body['sources'][unit]['ast']
    target = [n for n in ast.get('nodes', ast.get('children', []))
              if n.get('nodeType', n.get('name')) == 'ContractDefinition'
              and n.get('attributes', n).get('name') == name]
    require(len(target) == 1, f'{cid} named declaration')
    span = list(map(int, target[0]['src'].split(':')[:2]))
    code = body['contracts'][unit][name]['evm']['bytecode']['object']
    require(span == record['named_ast_bytes'] and len(code) == record['bytecode_hex_characters'] > 0,
            f'{cid} AST source span or bytecode')
    return cid


def check(compiler_dirs=(), rerun=False, fetch_missing=None):
    meta = json.loads((BASE / 'coverage.json').read_bytes())
    roster = jsonl(BASE / 'contracts.jsonl')
    spec = importlib.util.spec_from_file_location('elsa_roster_reader',
                ROOT / 'work/audit-evidence-20261121/run_ours.py')
    method = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(method)
    inputs, blind_sha = method.blind_records(BASE / 'blind')
    bindings = json.loads((BASE / 'evaluation-bindings.json').read_bytes())
    comp = jsonl(BASE / 'compilation.jsonl')
    index = csvrows(BASE / 'index.csv')
    locations = csvrows(BASE / 'locations.csv')
    require(len(roster) == meta['contracts'] == len(comp) == len(bindings) == len(inputs) == len(index), 'roster sizes')
    require(meta['blind_sha256'] == blind_sha and meta['labels_jsonl_sha256'] == digest((BASE/'contracts.jsonl').read_bytes()), 'frozen digests')
    require(all(len({r[field] for r in roster}) == len(roster) for field in
                ('id','sha256','upstream_sha256','normalized_declaration_sha256')), 'duplicate sources or declarations')
    hosts = [r['parent_template_group'] for r in roster if r.get('parent_template_group')]
    require(len(hosts)==len(set(hosts)), 'duplicate published parent host')
    require({r['local_source'] for r in roster} == {str(p.relative_to(BASE)) for p in (BASE/'sources').glob('*.sol')}, 'source inventory')
    require({c['input_file'] for c in comp} == {str(p.relative_to(BASE)) for p in (BASE/'compiler-inputs').glob('*.gz')}, 'compiler inventory')
    families, primary = Counter(), Counter()
    ranges, targets = {}, {}
    for row, b, src, c, ix in zip(roster, bindings, inputs, comp, index):
        cid = row['id']
        raw = (BASE / row['local_source']).read_bytes()
        require(cid == ix['id'] == b['dataset_id'] == c['id'] and b['neutral_id'] == src['id'] == ix['neutral_id'], cid+' ids')
        require(raw == src['source'].encode() and digest(raw) == src['snapshot_id'] == b['snapshot_id'] ==
                row['sha256'] == c['neutral_primary_sha256'] == b['raw_sha256'], cid+' blind bytes')
        require(c['raw_sha256'] == row['upstream_sha256'] == b['upstream_sha256'] == ix['upstream_sha256'],cid+' original digest')
        request = gzip.decompress((BASE/c['input_file']).read_bytes())
        data = json.loads(request)
        require(digest(request) == c['standard_input_sha256'] and data['sources'][c['source_unit']]['content'].encode() == raw,
                cid+' compiler input')
        require(len(data['sources']) == c['dependencies']+1 and c['status']=='verified' and c['ast'] and c['codegen']
                and not c['abstract'] and c['bytecode_hex_characters']>0, cid+' artifact')
        a, n = c['named_ast_bytes']
        require(c['declaration_lines'] == row['declaration_lines'] == [raw[:a].count(b'\n')+1,raw[:a+n].count(b'\n')+1],
                cid+' declaration span')
        tags = {f['smartbugs_family'] for f in row['findings']}
        require(tags == set(row['target_families']) and row['assigned_family'] in tags and tags <= set(FAMILIES), cid+' families')
        require(row['source_blob_url'].startswith('https://') and (row.get('source_commit') or row.get('archive_revision')), cid+' source')
        families.update(tags)
        primary.update([row['assigned_family']])
        lo, hi = row['declaration_lines']
        for finding in row['findings']:
            dt = date.fromisoformat(finding['reference_date'])
            require(date(2026,1,1) <= dt <= date(2026,11,22) and finding['publisher_finding_id']
                    and finding['time_evidence'] and finding['finding_url'].startswith('https://'),cid+' publisher/date')
            key = (cid,finding['finding_key'])
            require(key not in ranges and finding['locations'],cid+' finding identifier or spans')
            ranges[key] = {tuple(x['lines']) for x in finding['locations']}
            targets[key] = (lo,hi,raw.splitlines(),finding['smartbugs_family'])
    for loc in locations:
        key = loc['id'], loc['finding_key']
        lo,hi,lines,tag = targets[key]
        a,b = int(loc['start']),int(loc['end'])
        require((int(loc['publisher_start']),int(loc['publisher_end'])) in ranges[key] and
                lo <= a <= b <= hi and loc['family']==tag and b''.join(lines[a-1:b]).strip(), str(key)+' evidence span')
    require({(r['id'],r['family']) for r in locations} == {(r['id'],t) for r in roster for t in r['target_families']}, 'every family has a nonblank evidence span')
    require(dict(families) == meta['known_contract_family_pairs'] and dict(primary) == meta['primary_counts'], 'coverage counts')
    require(Counter((r['id'], r['family']) for r in csvrows(BASE/'labels.csv')) ==
            Counter((r['id'], t) for r in roster for t in r['target_families']), 'label inventory')
    by_id = {r['id']:r for r in index}
    panel = csvrows(BASE/'quota-panel.csv')
    require(len({r['id'] for r in panel}) == len(panel) == meta['capped_panel_contracts'] and
            all(r == by_id[r['id']] for r in panel), 'quota panel membership')
    panel_counts = Counter(t for r in panel for t in r['families'].split('|'))
    require(dict(panel_counts)==meta['capped_panel_labels'] and max(panel_counts.values())<=22,
            'actual multi-label quota')
    require(sum(r['label_scope']=='publisher_timestamp_dependency_template' for r in roster)
            == meta['publisher_time_template_contracts'], 'time template count')
    hints = csvrows(BASE/'name-and-exposure-audit.csv')
    require([r['id'] for r in hints] == [r['id'] for r in roster] and
            sum(bool(r['matching_known_family']) for r in hints) == meta['named_family_hints'], 'name audit')
    eligible = [r for r in csvrows(BASE/'screening.csv') if r['eligible']=='yes']
    require(set(r['upstream_sha256'] for r in roster) <= {r['upstream_sha256'] for r in eligible}
            and len(eligible)==meta['eligible_codegen_after_dedup'], 'eligibility')
    supplement = BASE/'adjacent-address-width'
    extra, = jsonl(supplement/'contracts.jsonl')
    bundle = supplement/'closure'
    payload = (bundle/'standard-input.json').read_bytes()
    extra_input = json.loads(payload)
    extra_receipt = json.loads((bundle/'compile-receipt.json').read_bytes())
    extra_locks = json.loads((bundle/'sources.lock.json').read_bytes())
    require(digest(payload)==extra_receipt['standard_input_sha256'] and set(extra_input['sources'])==
            {v['path'] for v in extra_locks}, 'address-width supplement closure')
    require(all(digest(extra_input['sources'][v['path']]['content'].encode())==v['sha256'] for v in extra_locks)
            and (supplement/extra['local_source']).read_bytes()==extra_input['sources'][extra['source_path']]['content'].encode(),
            'address-width supplement source binding')
    require(extra['sha256']==digest((supplement/extra['local_source']).read_bytes()) and
            all(a['abstract'] and a['typechecked'] and a['bytecode_bytes']==0 for a in extra_receipt['targets'].values()),
            'address-width supplement targets')
    if rerun:
        catalog = json.loads((BASE/'compiler-releases.json').read_bytes())
        bins = {}
        for v in {r['compiler'] for r in comp}:
            names = [f'solc-v{v}', f'solc-{v}', f'solc-{v}/solc-{v}']
            candidates = (Path(d)/name for d in compiler_dirs for name in names)
            expected = catalog[v]['sha256']
            exe = next((p for p in candidates if p.is_file() and digest(p.read_bytes()) == expected), None)
            if exe is None and fetch_missing is not None:
                from urllib.parse import urlsplit
                fetch_spec = importlib.util.spec_from_file_location('elsa_pinned_solc',ROOT/'work/annotated-contracts-2026-v1-run/prepare_compilers.py')
                downloader = importlib.util.module_from_spec(fetch_spec)
                fetch_spec.loader.exec_module(downloader)
                name = urlsplit(catalog[v]['url']).path.rsplit('/',1)[-1]
                require(catalog[v]['url'] == downloader.BASE + name, 'unexpected compiler URL')
                fetch_missing.mkdir(parents=True,exist_ok=True)
                downloader.fetch(v,{'releases':{v:name},'builds':[{'path':name,'sha256':expected,'longVersion':name.split('-v',1)[1]}]},fetch_missing)
                exe = fetch_missing/('solc-v'+v)
            require(exe is not None, f'Provide solc {v} matching {expected} from {catalog[v]["url"]}')
            bins[v] = exe.resolve()
        require(all(r['compiler_sha256'] == catalog[r['compiler']]['sha256'] for r in comp), 'compiler manifest')
        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(lambda r: compile_one(r,bins[r['compiler']]),comp))
        supplemental_bin = bins.get('0.8.26')
        if supplemental_bin is None:
            supplemental_bin = next((Path(d)/name for d in compiler_dirs for name in
                        ('solc-v0.8.26','solc-0.8.26','solc-0.8.26/solc-0.8.26') if (Path(d)/name).is_file()),None)
        require(supplemental_bin and digest(supplemental_bin.read_bytes())==extra_receipt['binary_sha256'],
                'address-width supplement compiler')
        run = subprocess.run([str(supplemental_bin.resolve()),'--standard-json'],input=payload,capture_output=True,check=True,timeout=120)
        parsed = json.loads(run.stdout[run.stdout.index(b'{'):])
        require(not any(e['severity']=='error' for e in parsed.get('errors',[])),'address-width supplement compile')
        for name, artifact in extra_receipt['targets'].items():
            nodes = parsed['sources'][artifact['path']]['ast']['nodes']
            require(any(n.get('name')==name and n.get('abstract') and n['src']==artifact['declaration_src'] for n in nodes),
                    'address-width supplemental abstract AST')
    print(f'{len(roster)} blind inputs accepted by ELSA, {sum(families.values())} family positives, {len(locations)} evidence spans'
          + (f', {len(comp)} named targets rebuilt with bytecode' if rerun else ''))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compile', action='store_true')
    parser.add_argument('--compiler-dir', action='append', type=Path, default=[])
    parser.add_argument('--fetch-missing', type=Path, help='Cache missing pinned Linux amd64 solc binaries in this directory')
    args = parser.parse_args()
    check([*args.compiler_dir,ROOT/'work/annotated-contracts-2026-v1-run/compilers',
           ROOT/'.venv-elsa/.solc-select/artifacts'], args.compile, args.fetch_missing)
