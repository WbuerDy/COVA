"""Build declaration review jobs solely from source material and the requested SWC inventory."""
import argparse
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from contract_evidence.evidence.model.scoped_diagnostics import active_checks, source_request
from contract_evidence.learning.small_model_training import atomic_json
from scripts.experiments.run_cluster_audit import read


def build(rows, scope):
    jobs = []
    if active_checks(scope):
        for row in rows:
            messages, schema = source_request(row['judgment_material'], scope)
            jobs.append(dict(id=row['id'], view='source', messages=messages, schema=schema, budget=1024))
    return jobs


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('material','scope','output'):
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    atomic_json(args.output, build(read(args.material), read(args.scope)))
