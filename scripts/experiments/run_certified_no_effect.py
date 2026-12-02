"""Publish an optional review of independently accepted private declaration removal certificates."""
import argparse
from copy import deepcopy
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from contract_evidence.common.schema import digest as object_digest
from contract_evidence.evidence.model import diagnostic_publication as publication
from scripts.experiments import run_no_effect_review as second, run_scoped_diagnostic_review as first

CATEGORY='SWC-135'
BASIS='solc:private_declaration_removal_certificate'
HASH_FIELDS=('compiler_sha256','original_output_sha256','variant_output_sha256','original_surface_sha256',
             'variant_surface_sha256','original_input_sha256','variant_input_sha256')


def _certificates(site):
    certs=site['native']
    if not certs:
        raise ValueError('Certificate site has no verified compiler result')
    for cert in certs:
        if (cert.get('site_id')!=site['site_id']
                or cert.get('certificate_sha256')!=object_digest({k:v for k,v in cert.items() if k!='certificate_sha256'})
                or cert.get('category')!=CATEGORY or cert.get('basis')!=BASIS or cert.get('snapshot_id')!=site['snapshot']
                or cert.get('file')!=site['path'] or cert.get('line')!=site['local_line']
                or any(not re.fullmatch(r'[0-9a-f]{64}',str(cert.get(k,''))) for k in HASH_FIELDS)
                or cert['original_surface_sha256']!=cert['variant_surface_sha256']
                or cert['original_input_sha256']==cert['variant_input_sha256']
                or not isinstance(cert.get('effective_settings'),dict) or not cert.get('removal_excerpt')):
            raise ValueError('Unbound private declaration removal certificate')
        removal,anchor=cert.get('removal_byte_range',{}),cert.get('source_byte_range',{})
        for span in (removal,anchor):
            if type(span.get('start'))!=int or type(span.get('length'))!=int or span['start']<0 or span['length']<=0:
                raise ValueError('Missing declaration or removal range')
        if (anchor['start']<removal['start'] or anchor['start']+anchor['length']>removal['start']+removal['length']):
            raise ValueError('Declaration anchor lies outside removed range')
    return certs


def publish_certified(candidate,report,audit,sites,decisions):
    if set(decisions)!={s['site_id'] for s in sites}:
        raise ValueError('Incomplete certificate assessment')
    expanded,published=publication.publish(candidate,report,{CATEGORY:sites} if sites else {},{})
    second.merge_candidates(expanded,sites)
    updated=deepcopy(audit)
    existing={s['site_id']:s for s in updated['sites'].get(CATEGORY,[])}
    witnesses,citations=[],[]
    for s in sites:
        sid=s['site_id']
        certs=_certificates(s)
        old=existing.get(sid)
        if old:
            if any(old[k]!=s[k] for k in ('snapshot','file','line','quote','start','end')):
                raise ValueError('Certificate collides with a different old site')
            old['native'].extend(c for c in certs if c not in old['native'])
        else:
            existing[sid]=deepcopy(s)
        decision=decisions[sid]
        if decision['decision'] not in ('accept','counterexample','insufficient'):
            raise ValueError('Unknown certificate verdict')
        if decision['decision']!='accept':
            continue
        if (not decision.get('reason','').strip() or not publication._matches(s,decision.get('quote'))):
            raise ValueError('Unbound acceptance of removal certificate')
        citation=dict(file=s['file'],line=s['line'],local_line=s['local_line'],snapshot=s['snapshot'],quote=s['quote'],
                      claim=decision['reason'],origin='accepted_removal_certificate')
        witness=dict(site_id=sid,certificates=deepcopy(certs),confirmation=deepcopy(decision))
        witnesses.append(dict(origin='removal_certificate',witness=witness))
        citations.append(citation)
    if sites:
        updated['sites'][CATEGORY]=list(existing.values())
    updated['removal_certificate_review']=dict(decisions=deepcopy(decisions),sites=[s['site_id'] for s in sites])
    if witnesses:
        if CATEGORY in published['findings']:
            f=published['findings'][CATEGORY]
            f.setdefault('citations',[]).extend(citations)
            f.setdefault('admissible_witnesses',[]).extend(witnesses)
        else:
            published['retained'].append(CATEGORY)
            published['findings'][CATEGORY]=dict(basis='verified_private_declaration_removal',citations=citations,
                admissible_witnesses=witnesses,views=['compiler_removal','independent_certificate_review'])
        if CATEGORY in published['unconfirmed']:
            published['unconfirmed'].remove(CATEGORY)
        published['pending'].pop(CATEGORY,None)
    return expanded,published,updated


def run(args):
    prior=args.prior_run
    scope=first.validated_scope(args.scope)
    active=CATEGORY in scope
    paths={k:prior/(k+'.json') for k in ('candidates','reports','protocol')}
    candidates,reports,protocol=(first.read(paths[k]) for k in ('candidates','reports','protocol'))
    auditfile=prior/'review-sites.json'
    audit=first.read(auditfile) if auditfile.is_file() else None
    materials=first.read(args.material)
    if protocol.get('schema')!='compiler-intent-and-unused-declarations-v1' or first.digest(args.material)!=protocol['material_sha256']:
        raise ValueError('Expected a sealed earlier no-effect review on the same sources')
    ci,ri,mi=map(first.index,(candidates,reports,materials))
    if not ci.keys()==ri.keys()==mi.keys() or (audit is not None and audit.keys()!=ci.keys()):
        raise ValueError('Source and prediction rosters differ')
    for cid,r in ri.items():
        forms={x['family'] for x in ci[cid]['categories']}
        if (set(r['retained'])!=r['findings'].keys() or not set(r['retained'])<=forms
                or r['snapshots']!=[u['snapshot'] for u in mi[cid]['judgment_material']['sources']]):
            raise ValueError('Unbound earlier report')
    code=[Path(__file__),Path(first.__file__),Path(second.__file__),Path(publication.__file__)]
    staged,job_map,jobs={}, {}, []
    if active:
        from contract_evidence.collection import removal_certificate as compiler
        from contract_evidence.collection import no_effect_declaration_review as earlier_compiler
        from contract_evidence.evidence.model import removal_review as model
        code.extend(Path(m.__file__) for m in (compiler,earlier_compiler,model))
        if audit is None:
            raise ValueError('Missing prior review-site ledger')
        for cid,c in ci.items():
            raw=first.load_raw(args,c)
            material=mi[cid]['judgment_material']
            certs=compiler.collect_certificates(raw,scope)
            sites=publication.assemble(raw,material,certs,[]).get(CATEGORY,[])
            if sum(len(s['native']) for s in sites)!=len(certs):
                raise ValueError('A removal certificate did not bind to the judgment source')
            staged[cid]=sites
            for site in sites:
                _certificates(site)
                view=site['site_id']
                messages,schema=model.request(material,site)
                jobs.append(dict(id=cid,view=view,messages=messages,schema=schema,budget=512))
                job_map[cid,view]=site
    if args.prepare_target:
        first.save_jobs(args.prepare_target,jobs)
        print(len(jobs),'certificate reviews',flush=True)
        return
    meta=dict(schema='private-removal-certificate-publication-v1',audit_scope=scope,checks=[CATEGORY] if active else [],
        contracts=len(ci),prior_sha256={k:first.digest(p) for k,p in paths.items()},
        material_sha256=first.digest(args.material),target_jobs=len(jobs),target_jobs_sha256=first.jobs_digest(jobs),
        code_sha256={p.name:first.digest(p) for p in code})
    if audit is not None:
        meta['prior_sha256']['review-sites']=first.digest(auditfile)
    if active:
        receipts=first.model_receipts(args.target_run,jobs) if jobs else {}
        if jobs:
            meta['target_receipts_sha256']=first.digest(args.target_run/'complete.json')
        decisions={cid:{} for cid in ci}
        for (cid,view),site in job_map.items():
            decisions[cid][view]=model.parse(receipts[cid,view]['raw'],site,mi[cid]['judgment_material'])
        out={cid:publish_certified(ci[cid],ri[cid],audit[cid],staged[cid],decisions[cid]) for cid in ci}
        candidates=[out[r['id']][0] for r in candidates]
        reports=[out[r['id']][1] for r in reports]
        audit={cid:t[2] for cid,t in out.items()}
    result={'candidates.json':candidates,'reports.json':reports,'protocol.json':meta}
    if audit is not None:
        result['review-sites.json']=audit
    second._write(args.verify_run or args.output,result,bool(args.verify_run))
    print(len(reports),'reports,',len(jobs),'certificate reviews',flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('prior-run','material','raw-dir','scope','target-run'):
        p.add_argument('--'+name,type=Path,required=name in ('prior-run','material'))
    mode=p.add_mutually_exclusive_group(required=True)
    for name in ('prepare-target','output','verify-run'):
        mode.add_argument('--'+name,type=Path)
    run(p.parse_args())
