"""Corroborate compiler-policy and visibility observations in a supplied Solidity build."""
from copy import deepcopy
import re

from contract_evidence.collection import declaration_witnesses as versions
from contract_evidence.collection.candidates import _source_files
from contract_evidence.collection.compiler_diagnostic_witnesses import _implicit_function, collect_compiler_witnesses
from contract_evidence.collection.no_effect_declaration_review import _Build
from contract_evidence.common.schema import digest
from contract_evidence.compiler.compiler_ast import SCHEMA, validate_artifact
from . import diagnostic_publication as publication
from .diagnostic_confirmation import _bound_fragment


CHECKS = {'SWC-100', 'SWC-102', 'SWC-108'}
_STRONG_VERSION = {'slither.solc-version.outdated', 'slither.solc-version.known-issues'}
_ADVISORY = re.compile(r'Version constraint ([^\n]+?) contains known severe issues \([^\n]*\)\n\s*- ([\w]+)')


def _range_advisories(raw, files, build):
    warnings = {}
    for report in versions._slither_reports(raw, files):
        match = _ADVISORY.match(report.get('description', ''))
        span = report.get('source_byte_range') or {}
        if match and span and report.get('lines'):
            warnings.setdefault((report['file'], span.get('start'), span.get('length')), []).append((match, report))
    if not warnings:
        return
    selected = tuple(build['compiler']['version'])
    for path, wrapper in build['files'].items():
        result = versions._directives(wrapper['ast'], path, files[path]['source'])
        if result is None:
            continue
        for anchor in result[1]:
            expr = anchor['version_constraint']
            intervals = versions._ranges(expr)
            if (not intervals or not any(lo <= selected and (hi is None or selected < hi) for lo, hi in intervals)
                    or re.fullmatch(versions._VERSION, expr)):
                continue
            span = anchor['source_byte_range']
            for match, report in warnings.get((path, span['start'], span['length']), []):
                if ''.join(match[1].split()) != expr or anchor['line'] not in report['lines']:
                    continue
                pinned = all(lo == selected and hi == versions._next_patch(selected) for lo, hi in intervals)
                issue = match[2]
                if pinned:
                    basis = 'slither.solc-version.known-issues'
                    message = (f'The pragma pins the selected compiler {versions._format(selected)}. '
                               f'Slither lists {issue} for the pinned release.')
                else:
                    basis = 'slither.solc-version.constraint-advisory'
                    message = (f'Slither lists {issue} for constraint {expr}. The compiler selected for this build '
                               f'is {versions._format(selected)}. Applicability to this build requires review.')
                yield dict(anchor, category='SWC-102', basis=basis, observation=message, advisory=issue,
                           compilation_id=raw['compiler_ast']['integrity_sha256'], snapshot_id=files[path]['snapshot_id'],
                           tool_report_id=report['id'])
                break


def _public_warnings(raw):
    result = {}
    for warning in raw['compiler_ast'].get('diagnostics', []):
        if (warning.get('severity') == 'warning'
                and warning.get('message', '').strip() == 'No visibility specified. Defaulting to "public".'):
            loc = warning.get('sourceLocation', {})
            result[loc.get('file'), loc.get('start')] = warning
    return result


def _public_abi_certificates(raw, files, verified, warnings):
    """Bind a new, non-inherited external entry to the exact declaration warned by old solc."""
    prov = raw['compiler_ast']['provenance']
    if (not warnings or tuple(verified['compiler']['version']) >= (0, 5, 0)
            or not prov.get('standard_input_sha256') or 'settings' not in prov):
        return {}
    build = _Build(raw, files, verified)
    if build.binary is None:
        return {}
    settings = deepcopy(build.standard['settings'])
    settings['outputSelection'] = {'*': {'': ['ast'], '*': ['abi', 'evm.methodIdentifiers']}}
    result = build.compile(settings)
    if not result or any(result.get('sources', {}).get(path, {}).get('ast') != tree
                         for path, tree in build.trees.items()):
        return {}
    outputs = result.get('contracts', {})
    contracts = {c['id']: outputs.get(path, {}).get(c['name'], {}) for path, c in build.contracts}
    certificates = {}
    for path, owner in build.contracts:
        if owner.get('contractKind') != 'contract' or not owner.get('fullyImplemented', True):
            continue
        product = contracts[owner['id']]
        if not product.get('abi') or not owner.get('linearizedBaseContracts'):
            continue
        bases = [contracts.get(cid) for cid in owner['linearizedBaseContracts'] if cid != owner['id']]
        if any(not p or not isinstance(p.get('abi'), list) for p in bases):
            continue
        abi_functions = [entry for entry in product['abi'] if entry.get('type') == 'function']
        inherited = [entry for p in bases for entry in p['abi'] if entry.get('type') == 'function']
        for fn in owner['nodes']:
            if fn.get('nodeType') != 'FunctionDefinition':
                continue
            source = build.sources[path]
            header = _implicit_function(fn, owner, source)
            full = source.span(fn)
            if not header or not full:
                continue
            warning = warnings.get((path, header[0]))
            if (not warning or warning['sourceLocation']['end'] != full[1]
                    or warning not in result.get('errors', [])):
                continue
            # Restrict to elementary canonical types. Unknown user types and
            # tuples require an ABI type projection beyond this certificate.
            params = [p.get('typeDescriptions', {}).get('typeString', '') for p in fn['parameters']['parameters']]
            if not all(re.fullmatch(r'(?:address|bool|string|bytes(?:[0-9]+)?|u?int[0-9]+)(?:\[[0-9]*\])*', t)
                       for t in params):
                continue
            def same_signature(entry):
                return entry.get('name') == fn['name'] and [p['type'] for p in entry['inputs']] == params
            matches = [e for e in abi_functions if same_signature(e)]
            if len(matches) != 1 or any(same_signature(e) for e in inherited):
                continue
            signature = fn['name'] + '(' + ','.join(params) + ')'
            selector = product.get('evm', {}).get('methodIdentifiers', {}).get(signature, '')
            if not re.fullmatch('[0-9a-f]{8}', selector):
                continue
            certificates[path, header[0]] = dict(signature=signature, selector=selector, abi_entry=matches[0],
                owner=owner['name'], ast_id=fn['id'], declaration_end=full[1], compiler_version=prov['compiler']['version'],
                compiler_sha256=prov['compiler']['sha256'], output_selection=settings['outputSelection'],
                abi_input_sha256=digest(dict(build.standard, settings=settings)),
                abi_sha256=digest(product['abi']), compilation_id=build.id)
    return certificates


def _record_site(candidate, audit, site):
    category, sid = site['category'], site['site_id']
    card = next((c for c in candidate['categories'] if c['family'] == category), None)
    if card is None:
        card = dict(family=category, categories=[category], entry_ids=[], report_ids=[], source_sites=[], neural_sites=[])
        candidate['categories'].append(card)
    projected = publication._candidate_site(site)
    signal = next((s for s in card['source_sites'] if s['signal_id'] == sid), None)
    if signal is None:
        card['source_sites'].append(projected)
    elif signal != projected:
        raise ValueError('Existing candidate spans a different source occurrence')
    if sid not in card['entry_ids']:
        card['entry_ids'].append(sid)
    group = audit.setdefault('sites', {}).setdefault(category, [])
    archived = next((s for s in group if s['site_id'] == sid), None)
    if archived is None:
        if any(c.get('site_id') == sid for c in audit.get('confirmed', {}).get(category, [])):
            raise ValueError('Target confirmation has no original archived review site')
        group.append(deepcopy(site))
    else:
        if any(archived.get(k) != v for k, v in site.items() if k not in ('native', 'source_model')):
            raise ValueError('Existing audit site spans a different source occurrence')
        # Keep the inputs actually seen by the archived targeted reviewer immutable.
        for witness in site['native']:
            if witness not in archived['native']:
                additions = archived.setdefault('additional_declaration_evidence', [])
                if witness not in additions:
                    additions.append(deepcopy(witness))


def _confirmation(site, witness, audit, original_card):
    cat, sid = site['category'], site['site_id']
    prior = next((s for s in audit.get('sites', {}).get(cat, []) if s['site_id'] == sid), None)
    if (not prior or any(prior.get(k) != v for k, v in site.items() if k not in ('native', 'source_model'))
            or witness not in prior['native']):
        return None
    for conf in audit.get('confirmed', {}).get(cat, []):
        q = conf.get('quote')
        if (conf.get('site_id') == sid and isinstance(conf.get('reason'), str) and conf['reason'].strip()
                and all(conf.get(k, site[k]) == site[k] for k in ('category', 'file', 'line', 'snapshot'))
                and publication._matches(site, q) and _bound_fragment(site, q)):
            if (not original_card or sid not in original_card['entry_ids']
                    or publication._candidate_site(site) not in original_card['source_sites']):
                raise ValueError('Archived confirmed site is missing from its original candidate')
            return conf
    return None


def _add_finding(report, site, native, confirmation, warning, abi):
    cat, sid = site['category'], site['site_id']
    finding = report['findings'].get(cat)
    if finding is None:
        finding = dict(basis='confirmed_compiler_declaration', views=['native', 'abi' if abi else 'targeted'],
                       citations=[], admissible_witnesses=[])
        report['findings'][cat] = finding
        report['retained'].append(cat)
        if cat in report['unconfirmed']:
            report['unconfirmed'].remove(cat)
        report.get('pending', {}).pop(cat, None)
    if any(row.get('witness', {}).get('site_id') == sid for row in finding.get('admissible_witnesses', [])):
        return
    proof = dict(site_id=sid, native=[deepcopy(native)])
    if confirmation:
        proof['confirmation'] = deepcopy(confirmation)
    if abi:
        proof['abi_certificate'] = deepcopy(abi)
    if warning:
        proof['compiler_warning'] = deepcopy(warning)
    # The claim is the reproducible compiler property, irrespective of broader
    # language the reviewer may have used about intent or runtime impact.
    claim = native['observation']
    if abi:
        claim += f' The compiled ABI of {abi["owner"]} exposes {abi["signature"]}.'
    finding.setdefault('citations', []).append(dict(file=site['file'], line=site['line'], local_line=site['local_line'],
        snapshot=site['snapshot'], quote=site['quote'], claim=claim, origin='confirmed_compiler_declaration',
        site_id=sid))
    finding.setdefault('admissible_witnesses', []).append(dict(origin='confirmed_compiler_declaration', witness=proof))


def review(raw, material, candidate, report, audit, scope):
    """Return updated candidates, report, and site ledger for the explicit audit scope."""
    out, revised, ledger = deepcopy((candidate, report, audit))
    checks = CHECKS.intersection(scope)
    if not checks:
        return out, revised, ledger
    if (not raw.get('id') or raw['id'] != candidate['id'] or raw['id'] != report['id']
            or report['snapshots'] != [u['snapshot'] for u in material['sources']]):
        raise ValueError('Different contract or source snapshot for declaration review')
    artifact = raw.get('compiler_ast') or {}
    if artifact.get('schema') != SCHEMA:
        return out, revised, ledger
    primary, files = _source_files(raw)
    build = validate_artifact(artifact, files, primary)
    if build['status'] != 'matched' or build['compiler']['status'] != 'known':
        return out, revised, ledger
    if any(u.get('compiler') != artifact['provenance']['compiler']['version'] for u in material['sources']):
        raise ValueError('Judgment material describes a different compiler')
    native = collect_compiler_witnesses(raw, checks)
    if 'SWC-102' in checks:
        native.extend(versions.collect_declaration_witnesses(raw, ['SWC-102']))
        native.extend(_range_advisories(raw, files, build))
    original = {c['family']: c for c in candidate['categories']}
    warnings = _public_warnings(raw)
    sites = publication.assemble(raw, material, native, [])
    certificates = _public_abi_certificates(raw, files, build, warnings) if sites.get('SWC-100') else {}
    for cat, group in sites.items():
        if cat not in original and cat not in revised['unconfirmed'] and cat not in revised['retained']:
            revised['unconfirmed'].append(cat)
        for site in group:
            _record_site(out, ledger, site)
            warning = abi = None
            witness = site['native'][0]
            if cat == 'SWC-102':
                witness = next((w for w in site['native'] if w['basis'] in _STRONG_VERSION), None)
                if not witness:
                    continue
            elif cat == 'SWC-100':
                span = witness['source_byte_range']
                warning = warnings.get((site['path'], span['start']))
                if not warning or warning['sourceLocation']['end'] < span['start'] + span['length']:
                    continue
                abi = certificates.get((site['path'], span['start']))
            elif cat not in report['retained']:
                # Default internal state on its own is a declaration convention.
                # Keep it reviewable; add citations when already independently published.
                continue
            conf = _confirmation(site, witness, audit, original.get(cat))
            if conf or abi:
                _add_finding(revised, site, witness, conf, warning, abi)
    return out, revised, ledger
