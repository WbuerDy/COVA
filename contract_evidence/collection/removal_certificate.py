"""Reproducible single-declaration removal certificates for a fixed Solidity build."""
import copy
import re

from contract_evidence.collection.no_effect_declaration_review import _references, _verified
from contract_evidence.common.schema import digest
from contract_evidence.source.source_index import _ast_walk, _mask


def _candidates(build):
    refs = _references(build)
    asm = set()
    for _, c in build.contracts:
        for node, _ in _ast_walk(c):
            if node.get('nodeType') == 'InlineAssembly':
                asm.add(c['id'])
                for ref in node.get('externalReferences', []):
                    if isinstance(ref,dict) and type(ref.get('declaration')) is int:
                        refs.add(ref['declaration'])
    for path,c in build.contracts:
        if (c.get('contractKind') != 'contract' or c.get('abstract') or not c.get('fullyImplemented',True)
                or asm.intersection(c['linearizedBaseContracts'])
                or any(d['id'] in asm and c['id'] in d['linearizedBaseContracts'] for _,d in build.contracts)):
            continue
        source=build.sources[path]
        for n in c['nodes']:
            if n.get('visibility')!='private' or n['id'] in refs or not n.get('name'):
                continue
            span=source.span(n)
            if not span:
                continue
            if n.get('nodeType')=='FunctionDefinition':
                body=source.span(n.get('body'))
                if (body and n.get('kind','function')=='function' and not n.get('isConstructor')
                        and n['name']!=c['name'] and not n.get('overrides') and not n.get('virtual')
                        and not n.get('baseFunctions')):
                    yield path,n,(span[0],body[0]),span
            elif n.get('stateVariable') is True and n.get('constant') is True:
                # The AST excludes the terminal semicolon of state declarations.
                tail=source.data[span[1]:].decode()
                semi=re.match(r'\s*;',_mask(tail))
                if semi:
                    yield path,n,span,(span[0],span[1]+len(tail[:semi.end()].encode()))


def _products(result, expected, files):
    if not result or set(result.get('sources',{}))!=set(files):
        return None
    products=[]
    for path, declarations in sorted(result.get('contracts',{}).items()):
        for name, output in sorted(declarations.items()):
            abi=output.get('abi')
            evm=output.get('evm',{})
            creation=evm.get('bytecode',{}).get('object')
            runtime=evm.get('deployedBytecode',{}).get('object')
            if not isinstance(abi,list) or not isinstance(creation,str) or not isinstance(runtime,str):
                return None
            products.append([path,name,abi,creation,runtime])
    if {(p[0],p[1]) for p in products}!=expected or not any(p[4] for p in products):
        return None
    return products


def collect_certificates(raw, scope):
    """Recompile original and erased builds, requiring equality of every ABI and bytecode object."""
    build=_verified(raw,scope)
    if build is None or build.binary is None:
        return []
    candidates=list(_candidates(build))
    if not candidates:
        return []
    expected={(path,c['name']) for path,c in build.contracts}
    settings=copy.deepcopy(build.standard['settings'])
    settings['outputSelection']={'*':{'*':['abi','evm.bytecode.object','evm.deployedBytecode.object']}}
    metadata_policy='Original metadata settings retained in both builds.'
    if build.version >= (0,6,0):
        settings.setdefault('metadata',{})['bytecodeHash']='none'
        metadata_policy='metadata.bytecodeHash=none in both builds to exclude the source-dependent metadata hash.'
    original_result=build.compile(settings)
    original=_products(original_result,expected,build.files)
    if original is None:
        return []
    original_input=dict(build.standard,settings=settings)
    common=dict(compiler_sha256=raw['compiler_ast']['provenance']['compiler']['sha256'],
                compiler_version='.'.join(map(str,build.version)),original_input_sha256=digest(original_input),
                original_output_sha256=digest(original_result),original_surface_sha256=digest(original),
                effective_settings=settings,metadata_hash_policy=metadata_policy)
    results=[]
    for path,n,anchor,removal in candidates:
        variant_result=build.compile(settings,path,removal)
        variant=_products(variant_result,expected,build.files)
        if variant!=original:
            continue
        source=build.sources[path].data
        lo,hi=removal
        fragment=source[lo:hi]
        variant_source=(source[:lo]+re.sub(rb'[^\r\n]',b' ',fragment)+source[hi:]).decode()
        inputs=copy.deepcopy(original_input)
        inputs['sources'][path]['content']=variant_source
        rec=build.witness(path,n,'solc:private_declaration_removal_certificate',
            f'Private declaration {n["name"]} has no compiler-resolved reference. Removing it in isolation '
            'preserved every ABI, creation bytecode object and runtime bytecode object in this build.',
            anchor,**common,declaration_name=n['name'],declaration_kind=n['nodeType'],
            variant_input_sha256=digest(inputs),variant_output_sha256=digest(variant_result),
            variant_surface_sha256=digest(variant),removal_byte_range=dict(start=lo,length=hi-lo),
            removal_excerpt=fragment.decode())
        # Candidate-site identities use Python character offsets. Compiler
        # evidence and mutation boundaries retain the exact UTF-8 byte spans.
        chars=[len(source[:offset].decode()) for offset in anchor]
        rec['site_id']='D'+digest([rec['category'],path,rec['snapshot_id'],*chars])[:24]
        rec['certificate_sha256']=digest(rec)
        results.append(rec)
    return results
