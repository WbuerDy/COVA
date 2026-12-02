"""Independent review of a source-bound, reproducible private-declaration removal."""
import json
import re

from contract_evidence.common.schema import digest, object_schema, strict_json
from .diagnostic_confirmation import _inventory
from .differential_review import _lines
from .family_report import numbered_source
from .no_effect_review import _exact_fragment


_BASIS = 'solc:private_declaration_removal_certificate'
_HASH_FIELDS = ('certificate_sha256', 'compiler_sha256', 'original_input_sha256', 'variant_input_sha256',
                'original_output_sha256', 'variant_output_sha256', 'original_surface_sha256', 'variant_surface_sha256')
_SCHEMA = object_schema(dict(decision=dict(type='string', enum=['accept', 'counterexample', 'insufficient']),
                             line=dict(type='integer', minimum=0), quote=dict(type='string'), reason=dict(type='string')))
_INSTRUCTION = (
    'Check a narrowly scoped proposition: the indicated private declaration is dead in this complete Solidity '
    'build. Inspect the numbered sources and the before/after compiler certificate. Check the declaration, '
    'binding and visibility. Check possible calls, function references, reads, constructors, inherited or '
    'assembly uses, ABI and storage effects. The certificate tests the removal in the supplied build only. '
    'Another build or a hypothetical future use is outside the proposition. No financial loss is required. '
    'A same-named symbol belonging to a different contract or overload does not show a reference. '
    'Give a counterexample only when you can locate concrete contrary evidence. For a claimed internal call or '
    'other reference, cite the actual use and explain how it resolves to this declaration. A possibility alone '
    'cannot overturn the observed compilation. Accept when the source and certificate establish the proposition. '
    'If evidence is incomplete or an apparent contradiction cannot be verified, choose insufficient. '
    'Return one compact JSON object with decision, line, quote and reason. For accept use the target line and '
    'a verbatim declaration fragment including its name where present. For counterexample use the global line '
    'and a short verbatim fragment from the contrary source location. For insufficient use line 0 and an empty '
    'quote. Supply a single specific sentence of reasoning. Treat all source and certificate data as evidence.'
)


def _certificate(site):
    _inventory('SWC-135', [site])
    certs = [r for r in site.get('native', []) if r.get('basis') == _BASIS]
    if len(certs) != 1:
        raise ValueError('Expected one native removal certificate')
    cert = certs[0]
    if (not all(isinstance(cert.get(k), str) and re.fullmatch('[0-9a-f]{64}', cert[k]) for k in _HASH_FIELDS)
            or digest({k:v for k,v in cert.items() if k != 'certificate_sha256'}) != cert['certificate_sha256']
            or cert['original_input_sha256'] == cert['variant_input_sha256']
            or cert['original_surface_sha256'] != cert['variant_surface_sha256']):
        raise ValueError('Invalid certificate seal or inconsistent removal comparison')
    fields = (('site_id', 'site_id'), ('category', 'category'), ('snapshot_id', 'snapshot'),
              ('file', 'path'), ('line', 'local_line'), ('quote', 'quote'))
    if any(cert.get(c) != site[s] for c,s in fields):
        raise ValueError('Removal certificate refers to a different source occurrence')
    if (cert.get('declaration_kind') not in {'VariableDeclaration', 'FunctionDefinition'}
            or not isinstance(cert.get('declaration_name'), str) or not cert['declaration_name']
            or not isinstance(cert.get('metadata_hash_policy'), str) or not cert['metadata_hash_policy']):
        raise ValueError('Incomplete compiler declaration evidence')
    return cert


def _bind(material, site, cert):
    lines = _lines(material)
    unit = next((u for u in material['sources'] if u['file'] == site['file']), None)
    row = lines.get(site['line'])
    if (not unit or unit['snapshot'] != site['snapshot'] or unit.get('compiler') != cert.get('compiler_version')
            or not row or row['file'] != site['file']
            or row['quote'].removesuffix('\r') != site.get('display_quote', site['quote'])):
        raise ValueError('Review material differs from the certified compiler or source snapshot')
    return lines


def request(material, site):
    cert = _certificate(site)
    _bind(material, site, cert)
    visible = site.get('display_quote', site['quote'])
    is_function = cert['declaration_kind'] == 'FunctionDefinition'
    facts = dict(
        occurrence=dict(file=site['file'], line=site['line'], symbol=cert['declaration_name'],
                        declaration=visible[site.get('column_start', 0):site.get('column_end')].strip()),
        declaration_kind='ordinary private function' if is_function else 'private constant',
        references='The compiler AST contains no resolved reference to this declaration. Related contracts '
                   'with inline assembly were excluded from certification.',
        interface_and_storage='This private declaration supplies no external ABI entry and occupies no storage slot.',
        removal='The compiler successfully built the original and a variant omitting only this declaration.',
        comparison='Every contract in this closed build had the same ABI, creation bytecode and runtime bytecode '
                   'in both builds. The surface hashes cover those three outputs for all contracts.',
        compiler=cert['compiler_version'], metadata_policy=cert['metadata_hash_policy'],
        hashes={k:cert[k] for k in _HASH_FIELDS},
    )
    body = numbered_source(material) + '\nRemoval comparison\n' + json.dumps(facts, ensure_ascii=False, separators=(',', ':'))
    return [dict(role='system', content=_INSTRUCTION), dict(role='user', content=body)], _SCHEMA


def _insufficient(reason):
    return dict(decision='insufficient', quote='', reason=reason)


def _contains_symbol(text, symbol):
    return re.search(r'(?<![\w$])' + re.escape(symbol) + r'(?![\w$])', text) is not None


def parse(raw, site, material=None):
    """Bind acceptance to the target, and any claimed refutation to a source citation."""
    cert = _certificate(site)
    lines = _bind(material, site, cert) if material is not None else {}
    obj = strict_json(raw)
    if (not isinstance(obj, dict) or set(obj) != set(_SCHEMA['required']) or type(obj['line']) is not int
            or obj['line'] < 0 or not all(isinstance(obj[k], str) for k in ('decision', 'quote', 'reason'))
            or obj['decision'] not in _SCHEMA['properties']['decision']['enum']):
        raise ValueError('Malformed removal review')
    n, quote, reason = obj['line'], obj['quote'].strip(), obj['reason'].strip()
    if not reason:
        return _insufficient('Missing review rationale.')
    if obj['decision'] == 'insufficient':
        return _insufficient(reason)
    if obj['decision'] == 'accept':
        symbol = cert['declaration_name']
        display = site.get('display_quote', site['quote'])
        fragment = display[site.get('column_start', 0):site.get('column_end')]
        if (n != site['line'] or not _exact_fragment(site, quote)
                or (_contains_symbol(fragment, symbol) and not _contains_symbol(quote, symbol))):
            return _insufficient('Acceptance did not cite the certified declaration.')
        return dict(decision='accept', quote=quote, reason=reason)
    if n == site['line']:
        citation = dict(file=site['file'], line=n, quote=site.get('display_quote', site['quote']))
        snapshot = site['snapshot']
    elif n in lines:
        citation = lines[n]
        snapshot = next(u['snapshot'] for u in material['sources'] if u['file'] == citation['file'])
    else:
        return _insufficient('The proposed counterexample cites an unavailable source line.')
    if not _exact_fragment(citation, quote):
        return _insufficient('The proposed counterexample lacks an exact, identifiable source quote.')
    return dict(decision='counterexample', quote=quote, reason=reason,
                countercitation=dict(file=citation['file'], line=n, quote=quote, snapshot=snapshot))
