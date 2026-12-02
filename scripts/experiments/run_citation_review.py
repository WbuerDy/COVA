"""Reassess a certified publication using its frozen source, compiler and review evidence."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from contract_evidence.collection import declaration_witnesses, no_effect_declaration_review
from contract_evidence.common.schema import strict_json
from contract_evidence.compiler import compiler_ast
from contract_evidence.evidence.model import (
    diagnostic_confirmation, diagnostic_publication, differential_citation_review, differential_review,
    pragma_review, proposal_corroboration, runtime_citation_review, unused_result_candidates,
)
from scripts.experiments import run_no_effect_review, run_scoped_diagnostic_review as scoped


def _load(path):
    data = path.read_bytes()
    return strict_json(data.decode('utf-8')), sha256(data).hexdigest()


def _validate(candidate, report, material):
    categories = [card['family'] for card in candidate['categories']]
    retained, unconfirmed = report['retained'], report['unconfirmed']
    listed = retained + unconfirmed
    if (len(set(categories)) != len(categories) or len(set(listed)) != len(listed)
            or set(listed) != set(categories) or set(retained) != set(report['findings'])
            or not set(report['pending']) <= set(unconfirmed)
            or report['snapshots'] != [unit['snapshot'] for unit in material['sources']]):
        raise ValueError(f"Inconsistent candidate, finding or source snapshot for {report['id']}")


def run(args):
    hashes = {}
    paths = {name: args.prior_run / (name + '.json') for name in ('protocol', 'candidates', 'reports')}
    paths.update(material=args.material, cluster_protocol=args.cluster_protocol, factual_protocol=args.factual_run / 'protocol.json',
                 factual_reports=args.factual_run / 'reports.json')
    audit_file = args.prior_run / 'review-sites.json'
    if audit_file.exists():
        paths['review-sites'] = audit_file
    inputs = {}
    for name, path in paths.items():
        inputs[name], hashes[name] = _load(path)

    prior, facts = inputs['protocol'], inputs['factual_protocol']
    if (prior.get('schema') != 'private-removal-certificate-publication-v1'
            or facts.get('schema') != 'source findings and independently confirmed leading diagnosis'
            or prior.get('material_sha256') != hashes['material'] or facts.get('input_sha256') != hashes['material']):
        raise ValueError('Expected a certified publication and factual review on the same judgment input')
    cluster = inputs['cluster_protocol']
    if (cluster.get('schema') != 'cluster-contract-audit-v1' or cluster.get('input_sha256') != hashes['material']
            or cluster.get('source_reports_sha256') != hashes['factual_reports']
            or cluster.get('source_protocol_sha256') != hashes['factual_protocol']):
        raise ValueError('Factual evidence differs from the records used in the archived cluster audit')
    scope = prior['audit_scope']
    if not isinstance(scope, list) or not all(isinstance(c, str) for c in scope) or len(set(scope)) != len(scope):
        raise ValueError('Invalid audit scope in prior publication')

    candidates, reports, materials, factual = (scoped.index(inputs[k]) for k in
                                              ('candidates', 'reports', 'material', 'factual_reports'))
    if (not candidates.keys() == reports.keys() == materials.keys() == factual.keys()
            or len(reports) != prior['contracts'] or len(factual) != facts['records']):
        raise ValueError('Candidate, report and factual review rosters differ')
    audit = inputs.get('review-sites')
    compiler_checks = sorted({'SWC-103', 'SWC-135'}.intersection(scope))
    if ((audit is None and compiler_checks) or
            (audit is not None and audit.keys() != reports.keys())):
        raise ValueError('Missing or mismatched prior source-site ledger')

    output = []
    for cid, original in reports.items():
        candidate = candidates[cid]
        material = materials[cid]['judgment_material']
        _validate(candidate, original, material)
        revised = differential_citation_review.review(material, original, factual[cid])
        if compiler_checks or runtime_citation_review.eligible(revised):
            raw = scoped.load_raw(args, candidate)
            if 'SWC-103' in scope:
                revised = pragma_review.review(raw, material, candidate, revised, audit[cid], scope)
            revised = runtime_citation_review.review_report(raw, candidate, revised)
            if 'SWC-135' in scope:
                candidate, audit[cid] = unused_result_candidates.expand(raw, material, candidate, audit[cid], scope)
                candidates[cid] = candidate
                if ('SWC-135' not in revised['findings'] and 'SWC-135' not in revised['unconfirmed']
                        and any(c['family'] == 'SWC-135' for c in candidate['categories'])):
                    revised = dict(revised, unconfirmed=[*revised['unconfirmed'], 'SWC-135'])
        _validate(candidate, revised, material)
        output.append(revised)

    modules = (scoped, compiler_ast, declaration_witnesses, no_effect_declaration_review, diagnostic_confirmation, diagnostic_publication,
               differential_review, proposal_corroboration, differential_citation_review, pragma_review,
               runtime_citation_review, unused_result_candidates)
    files = [Path(__file__), *(Path(module.__file__) for module in modules)]
    protocol = dict(schema='source-citation-publication-v1', audit_scope=scope, checks=compiler_checks, contracts=len(output),
                    material_sha256=hashes['material'], inputs_sha256=hashes,
                    code_sha256={p.name: scoped.digest(p) for p in files}, new_model_calls=0)
    result = {'protocol.json': protocol, 'candidates.json': list(candidates.values()), 'reports.json': output}
    if audit is not None:
        result['review-sites.json'] = audit
    run_no_effect_review._write(args.verify_run or args.output, result, bool(args.verify_run))
    print(f"{len(output)} contracts, {sum(len(r['retained']) for r in output)} retained categories")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prior-run', type=Path, required=True, help='Certified publication directory')
    parser.add_argument('--material', type=Path, required=True, help='Frozen judgment input')
    parser.add_argument('--factual-run', type=Path, required=True, help='Source findings on the same input')
    parser.add_argument('--cluster-protocol', type=Path, required=True, help='Upstream cluster receipt binding the factual reports')
    parser.add_argument('--raw-dir', type=Path, help='Directory for old candidates without a stored input path')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--output', type=Path)
    mode.add_argument('--verify-run', type=Path)
    run(parser.parse_args())
