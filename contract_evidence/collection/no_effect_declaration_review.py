"""Second-review, compiler-bound observations of unused declarations and view-only receivers."""
import bisect
import copy
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from contract_evidence.collection.candidates import _source_files
from contract_evidence.collection.compiler_diagnostic_witnesses import _Source
from contract_evidence.common.schema import digest
from contract_evidence.compiler.compiler_ast import SCHEMA, validate_artifact
from contract_evidence.source.source_index import _ast_walk, _mask


@lru_cache(maxsize=32)
def _binary_hash(path, size, timestamp):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class _Build:
    def __init__(self, raw, files, checked):
        a = raw['compiler_ast']
        self.id = a['integrity_sha256']
        self.version = tuple(checked['compiler']['version'])
        self.warnings = a['diagnostics']
        self.files = files
        self.sources = {p:_Source(f['source'],a['files'][p]['source_id']) for p,f in files.items()}
        self.trees = {p:w['ast'] for p,w in checked['files'].items()}
        self.nodes = {n['id']:n for tree in self.trees.values() for n,_ in _ast_walk(tree)
                      if type(n.get('id')) is int}
        self.contracts = [(p,n) for p,tree in self.trees.items() for n in tree['nodes']
                          if n.get('nodeType')=='ContractDefinition']
        prov = a['provenance']
        self.standard = dict(language='Solidity',sources={p:{'content':f['source']} for p,f in files.items()},
                             settings=prov['settings'])
        self.binary = None
        if digest(self.standard) == prov.get('standard_input_sha256'):
            version = '.'.join(map(str,self.version))
            path = Path(__file__).resolve().parents[2]/'.local-runtime'/'solcx'/('solc-v'+version)
            if path.is_file():
                stat = path.stat()
                if _binary_hash(path,stat.st_size,stat.st_mtime_ns)==prov['compiler'].get('sha256'):
                    self.binary = path

    def compile(self, settings, file=None, erase=None):
        if self.binary is None:
            return None
        obj = copy.deepcopy(self.standard)
        obj['settings'] = settings
        if erase:
            data = self.sources[file].data
            lo,hi = erase
            blanked = re.sub(rb'[^\r\n]',b' ',data[lo:hi])
            obj['sources'][file]['content'] = (data[:lo]+blanked+data[hi:]).decode()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                run = subprocess.run([str(self.binary),'--standard-json'],cwd=tmp,input=json.dumps(obj).encode(),
                                     capture_output=True,timeout=30,check=False)
            if run.returncode:
                return None
            result = json.loads(run.stdout)
        except (OSError, subprocess.TimeoutExpired, ValueError):
            return None
        if not isinstance(result,dict) or any(e.get('severity')=='error' for e in result.get('errors',[])):
            return None
        return result

    def witness(self, file, node, basis, observation, span=None, **extra):
        source = self.sources[file]
        lo,hi = span or source.span(node)
        line = bisect.bisect_right(source.starts,lo)
        return dict(category='SWC-135',file=file,line=line,quote=source.lines[line-1].removesuffix('\r'),
                    source_byte_range=dict(start=lo,length=hi-lo),snapshot_id=self.files[file]['snapshot_id'],
                    compilation_id=self.id,basis=basis,observation=observation,ast_id=node['id'],**extra)


def _verified(raw, allowed_swc):
    artifact = raw.get('compiler_ast')
    if 'SWC-135' not in allowed_swc or not isinstance(artifact,dict) or artifact.get('schema')!=SCHEMA:
        return None
    try:
        primary,files = _source_files(raw)
    except ValueError:
        return None
    checked = validate_artifact(artifact,files,primary)
    if (checked['status']!='matched' or not checked['compiler'].get('version')
            or any(not isinstance(w['ast'].get('nodes'),list) for w in checked['files'].values())):
        return None
    return _Build(raw,files,checked)


def _references(build):
    used=set()
    for node in build.nodes.values():
        if isinstance(node.get('referencedDeclaration'),int):
            used.add(node['referencedDeclaration'])
        for key in ('overloadedDeclarations','baseFunctions'):
            used.update(node.get(key,[]))
        for entry in node.get('internalFunctionIDs',{}):
            if str(entry).isdecimal():
                used.add(int(entry))
    return used


def _surface(build, settings, file=None, span=None):
    output = build.compile(settings,file,span)
    if not output or not output.get('contracts'):
        return None
    products = {}
    for name,entries in output['contracts'].items():
        for contract,entry in entries.items():
            evm = entry.get('evm',{})
            if not all('object' in evm.get(kind,{}) for kind in ('bytecode','deployedBytecode')):
                return None
            products[name,contract] = [entry['abi'],evm['bytecode']['object'],evm['deployedBytecode']['object']]
    if not any(values[2] for values in products.values()):
        return None
    return digest([[*key,*value] for key,value in sorted(products.items())])


def collect_unused_witnesses(raw, allowed_swc):
    """Inventory private declarations and check non-private candidates against the compiled interfaces and code."""
    b = _verified(raw,allowed_swc)
    if not b:
        return []
    assembly = any(n['nodeType']=='InlineAssembly' for n in b.nodes.values())
    refs = _references(b)
    derived = {base for _,c in b.contracts for base in c.get('linearizedBaseContracts',[]) if base!=c['id']}
    items = []
    settings = copy.deepcopy(b.standard['settings'])
    settings['outputSelection'] = {'*':{'*':['abi','evm.bytecode.object','evm.deployedBytecode.object']}}
    settings.setdefault('metadata',{})['bytecodeHash']='none'
    original_hash = None
    checked_surface = False

    def equivalence(path, span):
        nonlocal original_hash,checked_surface
        if b.version < (0,6,0) or b.binary is None:
            return None
        if not checked_surface:
            original_hash = _surface(b,settings)
            checked_surface = True
        if original_hash and original_hash==_surface(b,settings,path,span):
            return original_hash

    for path,c in b.contracts:
        if c.get('contractKind')!='contract' or c.get('abstract') or not c.get('fullyImplemented',True):
            continue
        if assembly and any(node.get('nodeType')=='InlineAssembly' for node,_ in _ast_walk(c)):
            continue
        # An internal declaration may be an extension point, or an exported
        # library/type interface. Restrict this stronger claim to a concrete
        # leaf without inheritance/virtual members, and verify build equivalence.
        leaf = (c.get('linearizedBaseContracts')==[c['id']] and c['id'] not in derived
                and not any(n.get('virtual') or n.get('overrides') for n in c['nodes']))
        source = b.sources[path]
        for n in c['nodes']:
            name = n.get('name')
            span = source.span(n)
            if not name or not span or n.get('id') in refs:
                continue
            kind = n.get('nodeType')
            anchor = span
            if kind=='FunctionDefinition':
                body = source.span(n.get('body'))
                if (not body or n.get('kind','function')!='function' or n.get('isConstructor')
                        or name==c['name'] or n.get('baseFunctions') or n.get('virtual') or n.get('overrides')):
                    continue
                anchor = span[0],body[0]
                if n['visibility']=='private':
                    proof = equivalence(path,span) if assembly else None
                    if assembly and not proof:
                        continue
                    items.append(b.witness(path,n,'solc:unreferenced_private_function',
                        f'Private function {name} has no compiler-resolved references in these sources.',anchor,
                        **({'unchanged_build_sha256':proof} if proof else {})))
                    continue
                if n['visibility']!='internal':
                    continue
            elif kind=='VariableDeclaration':
                if n.get('stateVariable') and n.get('visibility')=='private' and n.get('constant'):
                    proof = None
                    if assembly:
                        tail = source.data[span[1]:].decode()
                        semi = re.match(r'\s*;',_mask(tail))
                        if not semi:
                            continue
                        proof = equivalence(path,(span[0],span[1]+len(tail[:semi.end()].encode())))
                        if not proof:
                            continue
                    items.append(b.witness(path,n,'solc:unreferenced_private_constant',
                        f'Private constant {name} has no compiler-resolved references and occupies no storage slot.',
                        **({'unchanged_build_sha256':proof} if proof else {})))
                # Unreferenced storage can be a reserved/upgrade layout, and
                # ordinary fields can have initializers with runtime effects.
                continue
            elif kind not in ('StructDefinition','EnumDefinition'):
                continue
            if not leaf or b.version < (0,6,0) or b.binary is None:
                continue
            if proof := equivalence(path,span):
                items.append(b.witness(path,n,'solc:unchanged_compiled_declaration',
                    f'{kind} {name} is unreferenced in this build. Removing it preserves all compiled ABIs, '
                    'creation bytecode and runtime bytecode with the source metadata hash excluded.',
                    anchor,unchanged_build_sha256=proof))
    return items


def _builtin(expr, name, types, build):
    return (isinstance(expr,dict) and expr.get('nodeType')=='Identifier' and expr.get('name')==name
            and type(expr.get('referencedDeclaration')) is int and expr['referencedDeclaration'] not in build.nodes
            and expr.get('typeDescriptions',{}).get('typeIdentifier','').startswith(types))


def _pure_warning(errors, file, span):
    return any(e.get('severity')=='warning' and
               re.fullmatch(r'Function state mutability can be restricted to pure\.?',e.get('message',''))
               and e.get('sourceLocation',{}).get('file')==file
               and e['sourceLocation'].get('start')==span[0] and e['sourceLocation'].get('end')==span[1]
               for e in errors)


def _adapter(body, statement, build):
    statements = body.get('statements',[])
    if len(statements)!=2 or statements[0] is not statement or statements[1].get('nodeType')!='Return':
        return False
    val = statements[1].get('expression',{})
    return (val.get('nodeType')=='MemberAccess' and val.get('memberName') in ('data','sig')
            and _builtin(val.get('expression'),'msg','t_magic_message',build))


def compiler_intent_sites(raw, allowed_swc):
    """Bind counterfactual mutability warnings or an identifiable compiler-facing adapter pattern."""
    b = _verified(raw,allowed_swc)
    if not b:
        return []
    result=[]
    for file,contract in b.contracts:
        source = b.sources[file]
        for fn in contract['nodes']:
            body = fn.get('body') or {}
            if fn.get('nodeType')!='FunctionDefinition' or fn.get('stateMutability')!='view' or not body:
                continue
            span = source.span(fn)
            if not span or _pure_warning(b.warnings,file,span):
                continue
            for statement in body.get('statements',[]):
                stmt_span = source.span(statement)
                if (not stmt_span or statement.get('nodeType')!='ExpressionStatement'
                        or not _builtin(statement.get('expression'),'this','t_contract$',b)):
                    continue
                # Erase only the receiver statement and its semicolon; retain
                # all original byte coordinates and leave the frozen build alone.
                following = source.data[stmt_span[1]:span[1]].decode()
                semi = re.match(r'\s*;',_mask(following))
                if not semi:
                    continue
                end = stmt_span[1]+len(following[:semi.end()].encode())
                removed = stmt_span[0],end
                variant = b.compile(b.standard['settings'],file,removed)
                if variant and _pure_warning(variant.get('errors',[]),file,span):
                    result.append(b.witness(file,statement,'solc:counterfactual_pure_warning',
                        'Removing this statement introduces a compiler warning for this function that its '
                        'mutability may be restricted to pure.',function_ast_id=fn['id']))
                elif not fn.get('modifiers') and _adapter(body,statement,b):
                    result.append(b.witness(file,statement,'solc:view_only_receiver_in_pure_adapter',
                        'This view function reads the contract receiver, then returns the message data or selector. '
                        'The receiver is the only read in this body that requires view mutability. '
                        'This is consistent with a compiler-facing purpose.',function_ast_id=fn['id']))
    return result
