"""Reassess a sealed citation review using compiler-bound findings on the same sources."""
import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from contract_evidence.collection import (
    compiler_diagnostic_witnesses, declaration_witnesses, no_effect_declaration_review,
    recall_build, redundant_condition_recall, redundant_guard_recall, shadow_recall,
)
from contract_evidence.compiler import compiler_ast
from contract_evidence.evidence.model import declaration_recall, diagnostic_publication, no_effect_recall, operation_recall, unused_result_candidates
from scripts.analysis import prepare_compiler_ast
from scripts.experiments import run_citation_review as previous, run_no_effect_review, run_scoped_diagnostic_review as scoped


def run(args):
    sources = {k: args.prior_run/(k+'.json') for k in ('candidates', 'reports', 'protocol')}
    sources['material'] = args.material
    audit = args.prior_run/'review-sites.json'
    if audit.is_file():
        sources['review-sites'] = audit
    inputs, hashes = {}, {}
    for name, path in sources.items():
        inputs[name], hashes[name] = previous._load(path)
    prior = inputs['protocol']
    if prior.get('schema') != 'source-citation-publication-v1' or prior.get('material_sha256') != hashes['material']:
        raise ValueError('Expected fourth-stage citation review bound to the supplied judgment material')
    scope = prior['audit_scope']
    if not isinstance(scope, list) or not all(isinstance(x, str) for x in scope) or len(set(scope)) != len(scope):
        raise ValueError('Invalid audit scope')
    checks = sorted(set(scope) & (declaration_recall.CHECKS | {'SWC-104','SWC-111','SWC-119','SWC-129','SWC-135'}))
    profile = args.profile
    if profile not in ('reviewed', 'complete'):
        raise ValueError('Unknown compiler review profile')
    candidates, reports, materials = (scoped.index(inputs[k]) for k in ('candidates','reports','material'))
    ledger = inputs.get('review-sites')
    if (not candidates.keys() == reports.keys() == materials.keys() or len(reports) != prior['contracts']
            or ledger is not None and ledger.keys() != reports.keys()):
        raise ValueError('Incomplete prior publication or mismatched sample roster')
    declarations = bool(declaration_recall.CHECKS.intersection(checks))
    if declarations and ledger is None:
        raise ValueError('Missing historical compiler site ledger')
    builds = {}
    for cid, report in reports.items():
        material = materials[cid]['judgment_material']
        candidate = candidates[cid]
        previous._validate(candidate, report, material)
        if checks:
            raw = scoped.load_raw(args, candidate)
            raw, receipt = recall_build.prepare(raw, material)
            if receipt is not None:
                builds[cid] = receipt
            if declarations:
                candidate, report, ledger[cid] = declaration_recall.review(raw, material, candidate, report, ledger[cid], scope)
            if 'SWC-135' in checks:
                candidate, report = no_effect_recall.review_report(raw, material, candidate, report, scope)
            findings = operation_recall.collect(raw, scope) + shadow_recall.collect(raw, scope)
            findings.extend(redundant_condition_recall.collect(raw, scope))
            guard_checks = redundant_guard_recall.probe(raw, scope)
            findings.extend(w for w in guard_checks if w['same_failure'])
            counterevidence = [w for w in guard_checks if not w['same_failure']]
            if counterevidence:
                report = dict(report, guard_counterevidence=counterevidence)
            if profile == 'complete':
                findings.extend(operation_recall.build_diagnostics(raw, scope))
            candidate, report = operation_recall.add_witnesses(raw, material, candidate, report, findings)
        previous._validate(candidate, report, material)
        candidates[cid], reports[cid] = candidate, report
    modules = (previous, scoped, run_no_effect_review, compiler_ast, compiler_diagnostic_witnesses, declaration_witnesses,
               no_effect_declaration_review, diagnostic_publication, unused_result_candidates, declaration_recall,
               no_effect_recall, operation_recall, recall_build, prepare_compiler_ast,
               redundant_condition_recall, redundant_guard_recall, shadow_recall)
    files = [Path(__file__), *(Path(m.__file__) for m in modules)]
    protocol = dict(schema='compiler-recall-publication-v1', inputs_sha256=hashes, audit_scope=scope, checks=checks,
                    profile=profile, contracts=len(reports), material_sha256=hashes['material'],
                    code_sha256={f.name: scoped.digest(f) for f in files}, new_model_calls=0)
    outputs = {'reports.json':list(reports.values()), 'candidates.json':list(candidates.values()), 'protocol.json':protocol}
    if ledger is not None:
        outputs['review-sites.json'] = ledger
    if builds:
        outputs['supplemental-builds.json'] = builds
    run_no_effect_review._write(args.verify_run or args.output, outputs, bool(args.verify_run))
    print(f"{len(reports)} contracts; {sum(len(r['retained']) for r in reports.values())} published categories")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prior-run', type=Path, required=True)
    parser.add_argument('--material', type=Path, required=True)
    parser.add_argument('--raw-dir', type=Path)
    parser.add_argument('--profile', choices=('reviewed','complete'), default='reviewed')
    out = parser.add_mutually_exclusive_group(required=True)
    out.add_argument('--output', type=Path)
    out.add_argument('--verify-run', type=Path)
    run(parser.parse_args())
