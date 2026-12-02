#!/usr/bin/env python3
"""Verify independent additions to a report against their original analyzer records and AST operations."""
import argparse
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from contract_evidence.common.schema import strict_json
from contract_evidence.evidence.model import independent_release
from contract_evidence.learning.small_model_training import atomic_json
from scripts.experiments.confirm_ranked_candidates import by_id,read
from scripts.experiments.run_cluster_audit import digest


def main(args):
    input_hash=digest(args.input)
    mat=by_id(read(args.input))
    lineage=by_id(read(args.stage1))
    roots=dict(base=args.base_run,expanded=args.expanded_run,differential=args.differential_run,cluster=args.cluster_run)
    reports={k:by_id(read(p/'reports.json')) for k,p in roots.items()}
    hashes={k:digest(p/'reports.json') for k,p in roots.items()}
    configs={k:read(p/'protocol.json') for k,p in roots.items()}
    if mat.keys()!=lineage.keys() or any(r.keys()!=mat.keys() for r in reports.values()):
        raise ValueError('The reports are for different contract rosters')
    for k,config in configs.items():
        if config.get('input_sha256',config.get('input_digests',{}).get('input'))!=input_hash:
            raise ValueError('Source input mismatch in '+k)
    for k in ('base','expanded'):
        if configs[k]['differential_sha256']!=hashes['differential']:
            raise ValueError('Differential report identity mismatch')
    if (configs['base']['include_independent'] or not configs['expanded']['include_independent']
            or any(configs['base'][f]!=configs['expanded'][f] for f in ('attestation_sha256','multiview_sha256'))):
        raise ValueError('The two source reports do not use the same underlying assessment')
    rows=[]
    for cid,material_record in mat.items():
        row=lineage[cid]
        wire=(args.artifact_root/row['native']).read_bytes()
        if sha256(wire).hexdigest()!=row['native_sha256']:
            raise ValueError('Unexpected original analyzer evidence')
        aligned=strict_json(wire.decode('utf-8'))
        result=independent_release.publish_report(material_record['judgment_material'],aligned,row['categories'],
                                                   **{k:r[cid] for k,r in reports.items()})
        rows.append(dict(id=cid,**result))
    reasons=Counter(e['reason'] for r in rows for e in r['extension_audit'].values())
    protocol=dict(schema='independent-ast-operation-tool-publication-v1',contracts=len(rows),
                  input_sha256=input_hash,stage1_sha256=digest(args.stage1),reports_sha256=hashes,
                  protocol_sha256={k:digest(p/'protocol.json') for k,p in roots.items()},
                  code_sha256={f.name:digest(f) for f in (Path(__file__),Path(independent_release.__file__))},
                  extension_dispositions=dict(reasons),predictions=sum(len(r['retained']) for r in rows))
    if args.verify:
        if read(args.output/'reports.json')!=rows or read(args.output/'protocol.json')!=protocol:
            raise ValueError('Archived decisions differ from the reconstruction')
    else:
        args.output.parent.mkdir(parents=True,exist_ok=True)
        if args.output.exists():
            raise FileExistsError(args.output)
        with TemporaryDirectory(dir=args.output.parent) as temporary:
            prepared=Path(temporary)/'release'
            prepared.mkdir()
            atomic_json(prepared/'protocol.json',protocol)
            atomic_json(prepared/'reports.json',rows)
            prepared.rename(args.output)
    print(len(rows),'contracts, extensions',dict(reasons),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('input','stage1','base-run','expanded-run','differential-run','cluster-run','output'):
        p.add_argument('--'+arg,type=Path,required=True)
    p.add_argument('--artifact-root',type=Path,default=Path.cwd(),help='Resolve Stage 1 original-evidence paths')
    p.add_argument('--verify',action='store_true')
    main(p.parse_args())
