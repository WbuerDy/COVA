"""Read installed native rule metadata without executing analyzers or models.

This partial inventory establishes declared detector capability, not detection
accuracy, path coverage or safety. ELSA's three-tool comparison motivates the
inventory; paper scores and absent rules never become unsupported claims.
"""
import ast
from collections import defaultdict
import json
from pathlib import Path
import re
from xml.etree import ElementTree
from zipfile import ZipFile

from contract_evidence.common.hashing import bytes_digest as _hash
from contract_evidence.collection.capabilities import build_profile
from contract_evidence.common.taxonomy import TOOL_CATEGORY_MAPS


_SLITHER = TOOL_CATEGORY_MAPS['slither']
_SMARTCHECK = TOOL_CATEGORY_MAPS['smartcheck']


def _basis(path, data=None, suffix=''):
    return dict(kind='installed_rule', reference=str(path) + suffix,
                sha256=_hash(path.read_bytes() if data is None else data))


def _package(root, environment, distribution, version):
    files = list((root / environment / 'lib').glob('python*/site-packages/' + distribution + '-*.dist-info/METADATA'))
    if len(files) != 1:
        return None, None
    match = re.search(r'^Version: (\S+)$', files[0].read_text(), re.M)
    observed = version.get('stdout', '')
    if not match or not re.search(r'(?<![\d.])v?' + re.escape(match[1]) + r'(?![\d.])', observed):
        return None, None
    return files[0].parent.parent, files[0]


def _imports(tree, package=''):
    result = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.ImportFrom) or not node.module:
            continue
        prefix = package.split('.')[:len(package.split('.')) - node.level + 1] if node.level else []
        if node.level and (not package or node.level > len(package.split('.'))):
            continue
        module = '.'.join([*prefix, node.module])
        for alias in node.names:
            result[alias.asname or alias.name] = module, alias.name
    return result


def _value(node, names):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return names.get(node.id)
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and
            node.func.attr == 'format' and isinstance(node.func.value, ast.Constant) and
            isinstance(node.func.value.value, str)):
        values = [_value(x, names) for x in node.args]
        if all(isinstance(x, str) for x in values):
            return node.func.value.value.format(*values)
    return None


def _slither(root, spec):
    site, metadata = _package(root, '.venv-elsa', 'slither_analyzer', spec['version'])
    if site is None:
        return []
    registry = site / 'slither/detectors/all_detectors.py'
    claims = defaultdict(list)
    for module, name in _imports(ast.parse(registry.read_text()), 'slither.detectors').values():
        path = site / (module.replace('.', '/') + '.py')
        if not path.is_file():
            continue
        for node in ast.parse(path.read_text()).body:
            if not isinstance(node, ast.ClassDef) or node.name != name:
                continue
            for field in node.body:
                if isinstance(field, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'ARGUMENT' for t in field.targets):
                    detector = _value(field.value, {})
                    if detector in _SLITHER:
                        claims[_SLITHER[detector]].extend([_basis(path), _basis(registry), _basis(metadata)])
    return _claims(claims)


def _mythril(root, spec):
    site, metadata = _package(root, '.venv-mythril', 'mythril', spec['version'])
    if site is None:
        return []
    constants = site / 'mythril/analysis/swc_data.py'
    names = {}
    for node in ast.parse(constants.read_text()).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names[target.id] = _value(node.value, names)
    registry = site / 'mythril/analysis/module/loader.py'
    tree = ast.parse(registry.read_text())
    imports = _imports(tree)
    active = {call.func.id for node in ast.walk(tree)
              if isinstance(node, ast.FunctionDef) and node.name == '_register_mythril_modules'
              for call in ast.walk(node) if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)}
    settings = site / 'mythril/support/support_args.py'
    # A disabled default must not be treated as an enabled arithmetic detector.
    enabled_integer = any(isinstance(n, ast.Assign) and _value(n.value, {}) is True and
        any((isinstance(t, ast.Attribute) and t.attr == 'use_integer_module') or
            (isinstance(t, ast.Name) and t.id == 'use_integer_module') for t in n.targets)
        for n in ast.walk(ast.parse(settings.read_text())))
    if not enabled_integer:
        active.discard('IntegerArithmetics')
    claims = defaultdict(list)
    for selected in sorted(active & set(imports)):
        module, name = imports[selected]
        path = site / (module.replace('.', '/') + '.py')
        for node in ast.parse(path.read_text()).body:
            if not isinstance(node, ast.ClassDef) or node.name != name:
                continue
            for field in node.body:
                if not isinstance(field, ast.Assign) or not any(isinstance(t, ast.Name) and t.id == 'swc_id' for t in field.targets):
                    continue
                codes = _value(field.value, names)
                if isinstance(codes, str) and re.fullmatch(r'\d{3}( \d{3})*', codes):
                    for code in codes.split():
                        claims['SWC-' + code].extend([_basis(path), _basis(registry), _basis(constants),
                                                    _basis(settings), _basis(metadata)])
    return _claims(claims)


def _smartcheck(root, spec):
    package = root / '.local-runtime/npm/lib/node_modules/@smartdec/smartcheck'
    jar = package / 'jdeploy-bundle/smartcheck-2.0-jar-with-dependencies.jar'
    metadata = package / 'package.json'
    if (spec['version'].get('npm_version') != json.loads(metadata.read_text())['version'] or
            spec['version'].get('jar_sha256') != _hash(jar.read_bytes())):
        return []
    with ZipFile(jar) as archive:
        data = archive.read('solidity-rules.xml')
    claims = defaultdict(list)
    for rule in ElementTree.fromstring(data):
        values = {child.tag.rsplit('}', 1)[-1]: child for child in rule}
        name = values.get('RuleId')
        if name is None or name.text not in _SMARTCHECK:
            continue
        if not any(n.tag.rsplit('}', 1)[-1] == 'XPath' and n.text and n.text.strip() for n in rule.iter()):
            continue
        claims[_SMARTCHECK[name.text]].extend([_basis(jar), _basis(metadata),
            _basis(jar, data, '!/solidity-rules.xml#' + name.text)])
    return _claims(claims)


def _claims(rows):
    return [dict(category=category, status='supported', basis=list({
        (b['reference'], b['sha256']): b for b in sources}.values()))
        for category, sources in sorted(rows.items())]


def local_profile(root, spec):
    """Inspect the native default inventory; unsupported custom selection stays unknown."""
    root = Path(root).resolve()
    selection = {'--detect', '-m', '--modules', '--custom-modules-directory',
                 '--disable-integer-module', '-r', '--rules'}
    altered = any(arg.split('=', 1)[0] in selection or arg.startswith('--exclude') for arg in spec['argv'])
    builders = {'slither': _slither, 'mythril': _mythril, 'smartcheck': _smartcheck}
    claims = []
    if not altered and spec['tool'] in builders:
        try:
            claims = builders[spec['tool']](root, spec)
        except (OSError, KeyError, ValueError, SyntaxError):
            claims = []
    return build_profile(spec['tool'], spec['version'], spec['argv'], claims)
