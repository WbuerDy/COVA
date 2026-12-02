"""Reconsider no-effect evidence from a sealed review against compiler intent and unused declarations."""
import argparse
from copy import deepcopy
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from contract_evidence.evidence.model import diagnostic_publication as publication
from contract_evidence.learning.small_model_training import atomic_json
from scripts.experiments import run_scoped_diagnostic_review as prior

CATEGORY = 'SWC-135'


def prior_decision(finding, previous, intent):
    """Retract only archived witnesses with matching site, citation and counterproof identities."""
    if not finding or finding.get('basis') != 'native_source_and_targeted_diagnostic':
        return finding, []
    citations, proofs = finding.get('citations',[]), finding.get('admissible_witnesses',[])
    if not citations or len(citations)!=len(proofs):
        return finding, []
    removed, remaining_citations, remaining_proofs = [], [], []
    for citation, proof in zip(citations,proofs):
        witness = proof.get('witness',{})
        sid=witness.get('site_id')
        site=previous.get(sid)
        if (proof.get('origin') != 'scoped_diagnostic' or not site
                or witness.get('confirmation',{}).get('site_id') != sid
                or any(citation.get(k) != site[k] for k in ('file','line','local_line','snapshot','quote'))):
            return finding, []
        if sid in intent:
            removed.append(sid)
        else:
            remaining_citations.append(citation)
            remaining_proofs.append(proof)
    if not removed:
        return finding,[]
    clean = dict(finding, citations=remaining_citations, admissible_witnesses=remaining_proofs)
    return clean if remaining_proofs else None, removed


def merge_candidates(row, sites):
    """Preserve candidates from either pass and their exact source-site identities."""
    if not sites:
        return row
    card=next(c for c in row['categories'] if c['family']==CATEGORY)
    old={s['signal_id'] for s in card['source_sites']}
    entries=set(card['entry_ids'])
    for site in sites:
        sid=site['site_id']
        if sid not in old:
            card['source_sites'].append(publication._candidate_site(site))
            old.add(sid)
        if sid not in entries:
            card['entry_ids'].append(sid)
            entries.add(sid)
    return row


def _prior_sites(finding):
    if not finding:
        return set()
    return {w['witness']['site_id'] for w in finding.get('admissible_witnesses',[])
            if w.get('origin')=='scoped_diagnostic' and w.get('witness',{}).get('site_id')}


def _staged(raw, material, prior_sites, prior_finding, source):
    from contract_evidence.collection import no_effect_declaration_review as compiler
    proofs = compiler.compiler_intent_sites(raw,[CATEGORY])
    intent = {s['site_id']:s for s in publication.assemble(raw,material,proofs,[]).get(CATEGORY,[])}
    before = {s['site_id']:s for s in prior_sites}
    keep,removed = prior_decision(prior_finding,before,set(intent))
    native = [w for s in prior_sites if s['site_id'] not in intent for w in s['native']]
    native.extend(compiler.collect_unused_witnesses(raw,[CATEGORY]))
    all_sites=publication.assemble(raw,material,native,source['observations']).get(CATEGORY,[])
    sites=[s for s in all_sites if s['site_id'] not in intent]
    return dict(sites=sites, intent=intent,removed=removed,keep=keep,source_rejections=source['rejected'])


def _release(candidate, report, old_audit, staged, decisions):
    cleaned=deepcopy(report)
    old=cleaned['findings'].pop(CATEGORY,None)
    if old:
        cleaned['retained'].remove(CATEGORY)
        if CATEGORY not in cleaned['unconfirmed']:
            cleaned['unconfirmed'].append(CATEGORY)
    if staged['removed']:
        cleaned['pending'][CATEGORY]=dict(reason='compiler_intent_at_quoted_sites',site_ids=staged['removed'])
    groups={CATEGORY:staged['sites']} if staged['sites'] else {}
    revised, final=publication.publish(candidate,cleaned,groups,{CATEGORY:decisions})
    merge_candidates(revised,staged['sites'])
    keep=staged['keep']
    if keep:
        fresh=final['findings'].get(CATEGORY)
        if fresh and keep.get('basis')=='native_source_and_targeted_diagnostic':
            known=_prior_sites(keep)
            fresh_entries=[(c,p) for c,p in zip(fresh['citations'],fresh['admissible_witnesses'])
                           if p['witness']['site_id'] not in known]
            keep=dict(keep,citations=keep['citations']+[c for c,p in fresh_entries],
                      admissible_witnesses=keep['admissible_witnesses']+[p for c,p in fresh_entries])
        final['findings'][CATEGORY]=keep
        if CATEGORY not in final['retained']:
            final['retained'].insert(report['retained'].index(CATEGORY),CATEGORY)
        if CATEGORY in final['unconfirmed']:
            final['unconfirmed'].remove(CATEGORY)
        final['pending'].pop(CATEGORY,None)
    audit=deepcopy(old_audit)
    retained=_prior_sites(staged['keep'])
    sites={s['site_id']:s for s in staged['sites']}
    conf={r['site_id']:r for r in decisions}
    for s in old_audit['sites'].get(CATEGORY,[]):
        if s['site_id'] in retained:
            sites[s['site_id']]=s
    for r in old_audit['confirmed'].get(CATEGORY,[]):
        if r['site_id'] in retained:
            conf[r['site_id']]=r
    audit['sites'][CATEGORY]=list(sites.values())
    audit['confirmed'][CATEGORY]=list(conf.values())
    audit['no_effect_review']=dict(withdrawn_sites=staged['removed'],compiler_intent=staged['intent'],
            inherited_supported=sorted(retained),rejected_source=staged['source_rejections'])
    return revised,final,audit


def _write(directory, outputs, verify):
    if verify:
        for name,rows in outputs.items():
            if prior.read(directory/name)!=rows:
                raise ValueError('Publication replay differs: '+name)
        return
    if directory.exists():
        raise FileExistsError(directory)
    directory.parent.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=directory.parent) as tmp:
        prepared=Path(tmp)/'publication'
        prepared.mkdir()
        for name,value in outputs.items():
            atomic_json(prepared/name,value)
        prepared.rename(directory)


def run(args):
    scope=prior.validated_scope(args.scope)
    enabled=CATEGORY in scope
    directory=args.prior_run
    inputs={name:directory/(name+'.json') for name in ('reports','candidates','protocol')}
    if args.candidates and prior.read(args.candidates)!=prior.read(inputs['candidates']):
        raise ValueError('Explicit candidate input differs from the prior publication')
    inventory=prior.read(inputs['candidates'])
    reports=prior.read(inputs['reports'])
    materials=prior.read(args.material)
    protocol=prior.read(inputs['protocol'])
    if protocol['material_sha256']!=prior.digest(args.material):
        raise ValueError('Prior publication and judgment materials differ')
    ci,ri,mi=map(prior.index,(inventory,reports,materials))
    if not ci.keys()==ri.keys()==mi.keys():
        raise ValueError('Contract rosters differ')
    for cid,r in ri.items():
        families={c['family'] for c in ci[cid]['categories']}
        if (r['snapshots']!=[s['snapshot'] for s in mi[cid]['judgment_material']['sources']]
                or set(r['retained'])!=set(r['findings']) or not set(r['retained'])<=families):
            raise ValueError('Unbound candidate/report '+cid)
    audit_path=directory/'review-sites.json'
    old_audit=prior.read(audit_path) if audit_path.is_file() else None
    if old_audit is not None and old_audit.keys()!=ci.keys():
        raise ValueError('Unbound prior source-site audit')
    sources,targets=[],[]
    code=[Path(__file__),Path(prior.__file__),Path(publication.__file__)]
    meta=dict(schema='compiler-intent-and-unused-declarations-v1',audit_scope=scope,checks=[CATEGORY] if enabled else [],
              contracts=len(ci),material_sha256=prior.digest(args.material),
              prior_sha256={k:prior.digest(p) for k,p in inputs.items()})
    if old_audit is not None:
        meta['prior_sha256']['review-sites']=prior.digest(audit_path)
    if enabled:
        from contract_evidence.evidence.model import no_effect_review as model
        if old_audit is None:
            raise ValueError('Active review requires initial source-site records')
        code.append(Path(model.__file__))
        for row in materials:
            messages,schema=model.blind(row['judgment_material'])
            sources.append(dict(id=row['id'],view='source',messages=messages,schema=schema,budget=1024))
    if args.prepare_source:
        prior.save_jobs(args.prepare_source,sources)
        print(len(sources),'source reviews',flush=True)
        return
    staged={}
    site_for_job={}
    if enabled:
        from contract_evidence.collection import no_effect_declaration_review as compiler
        code.append(Path(compiler.__file__))
        raw_sources=prior.model_receipts(args.source_run,sources)
        meta['source_receipts_sha256']=prior.digest(args.source_run/'complete.json')
        for cid,c in ci.items():
            raw=prior.load_raw(args,c)
            material=mi[cid]['judgment_material']
            parsed=model.parse_blind(raw_sources[cid,'source']['raw'],material)
            item=_staged(raw,material,old_audit[cid]['sites'].get(CATEGORY,[]),ri[cid]['findings'].get(CATEGORY),parsed)
            staged[cid]=item
            retained=_prior_sites(item['keep'])
            for site in item['sites']:
                if not site['native'] or site['site_id'] in retained:
                    continue
                view=site['site_id']
                messages,schema=model.target(material,[site])
                targets.append(dict(id=cid,view=view,messages=messages,schema=schema,budget=384))
                site_for_job[cid,view]=site
    if args.prepare_target:
        prior.save_jobs(args.prepare_target,targets)
        print(len(targets),'single-site reviews',flush=True)
        return
    new_audit=old_audit
    if enabled:
        receipts=prior.model_receipts(args.target_run,targets) if targets else {}
        if targets:
            meta['target_receipts_sha256']=prior.digest(args.target_run/'complete.json')
            if prior.read(args.source_run/'protocol.json')['revision']!=prior.read(args.target_run/'protocol.json')['revision']:
                raise ValueError('Source and target model revision differ')
        decisions={cid:[] for cid in ci}
        for (cid,view),site in site_for_job.items():
            decisions[cid].extend(model.parse_target(receipts[cid,view]['raw'],[site]))
        out={cid:_release(c,ri[cid],old_audit[cid],staged[cid],decisions[cid]) for cid,c in ci.items()}
        inventory=[out[r['id']][0] for r in inventory]
        reports=[out[r['id']][1] for r in reports]
        new_audit={cid:v[2] for cid,v in out.items()}
    meta.update(source_jobs=len(sources),target_jobs=len(targets),source_jobs_sha256=prior.jobs_digest(sources),
                target_jobs_sha256=prior.jobs_digest(targets),code_sha256={p.name:prior.digest(p) for p in code})
    outputs={'reports.json':reports,'candidates.json':inventory,'protocol.json':meta}
    if new_audit is not None:
        outputs['review-sites.json']=new_audit
    _write(args.verify_run or args.output,outputs,bool(args.verify_run))
    print(len(reports),'reports,',len(sources),'source reviews,',len(targets),'single-site reviews',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('prior-run','material','candidates','scope','raw-dir','source-run','target-run'):
        parser.add_argument('--'+name,type=Path,required=name in ('prior-run','material'))
    operation=parser.add_mutually_exclusive_group(required=True)
    for name in ('prepare-source','prepare-target','output','verify-run'):
        operation.add_argument('--'+name,type=Path)
    run(parser.parse_args())
