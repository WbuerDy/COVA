"""Export source-only supplemental facts for an existing candidate inventory."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from contract_evidence.evidence.model import family_supplement
from scripts.data.collect_elsa143 import atomic_json


def export(inventory, root, output):
    raw = inventory.read_bytes()
    records = json.loads(raw)
    rows, seen = [], set()
    for record in records:
        if record['id'] in seen:
            raise ValueError('Duplicate record identifier')
        seen.add(record['id'])
        archive = (root/record['native']).read_bytes()
        if sha256(archive).hexdigest() != record['native_sha256']:
            raise ValueError('Native Stage 1 archive digest mismatch')
        supplement = family_supplement.build_family_supplement(json.loads(archive),record['categories'])
        rows.append(dict(id=record['id'],supplement=supplement))
    output.parent.mkdir(parents=True,exist_ok=True)
    atomic_json(output,rows)
    manifest = dict(schema='family-supplement-export-v1', records=len(records),
                    candidate_families=sum(len(r['categories']) for r in records),
                    inventory_sha256=sha256(raw).hexdigest(),
                    exporter_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),
                    builder_sha256=sha256(Path(family_supplement.__file__).read_bytes()).hexdigest(),
                    output_sha256=sha256(output.read_bytes()).hexdigest())
    atomic_json(output.with_name(output.stem+'-manifest.json'),manifest)
    return manifest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidates',type=Path,required=True)
    parser.add_argument('--root',type=Path,default=Path.cwd())
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    print(json.dumps(export(args.candidates,args.root,args.output)))
