"""Public source/compiler-bound AST supervision, with explicit weak-label provenance.

This module never loads ELSA evaluation labels or imports a model. Compilation uses
unchanged full sources; comment removal is confined to visible prompt material.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import subprocess

from contract_evidence.data.public_corpus import _tokens as lexical_tokens, fingerprint
from contract_evidence.data.small_model_data import CloneIndex, normalized_hash
from contract_evidence.learning.small_model_schema import strip_comments
from contract_evidence.learning.neural_anchor_schema import (ALLOWED_SWC_IDS, anchor_messages,
    canonical_json, freeze_query, parse_anchor_prediction, encode_anchor_training_row)
from contract_evidence.learning.small_model_training import atomic_json, file_sha256, sha256

OPERATION_KINDS={'FunctionCall','Assignment','UnaryOperation','BinaryOperation','MemberAccess','IndexAccess','Identifier','InlineAssembly'}
CONTEXT_KINDS={'VariableDeclaration','PragmaDirective','FunctionDefinition'}


# Mechanism-only public category titles. Identical for positive/count-zero
# historical cases, independent of filenames, variants and annotation verdicts.
SWC_MECHANISM_TITLES=dict(zip(ALLOWED_SWC_IDS,(
    'Function visibility','Integer arithmetic','Compiler version','Compiler version range',
    'External call return value','Ether withdrawal authorization','Contract destruction authorization',
    'Reentrant control flow','State variable visibility','Storage reference initialization',
    'Assertion condition','Language construct deprecation','Delegatecall target',
    'External call failure control flow','Transaction ordering','Transaction origin authorization',
    'Block timestamp dependency','Signature malleability','Constructor naming','Variable binding and shadowing',
    'On-chain randomness','Signature replay domain','Signature signer verification','Requirement condition',
    'Storage write address','Inheritance order','External call gas','Function pointer jump destination',
    'Loop gas consumption','Assignment operator','Bidirectional Unicode source text','Variable usage',
    'Account Ether balance','Packed ABI encoding boundaries','Call gas stipend','Expression effects',
    'On-chain data visibility')))


def blank_comment_bytes(raw):
    """Blank complete comments without changing a single byte offset/newline."""
    pattern=rb'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?\*/'
    return re.sub(pattern,lambda m:re.sub(rb'[^\n]',b' ',m[0]) if m[0].startswith((b'//',b'/*')) else m[0],raw)


def mechanism_description(text):
    text=re.sub(r'\(\s*(?:fixed|safe|vulnerable|vuln|buggy|patched|corrected|insecure)\s*\)','',text,flags=re.I)
    text=re.sub(r'\b(?:fixed|safe|vulnerable|vuln|buggy|patched|corrected|insecure)\b','',text,flags=re.I)
    return re.sub(r'\s+',' ',text).strip(' -:;')


def is_explicit_zero(label):
    return type(label.get('count')) is int and label['count']==0 and label.get('swc') in ALLOWED_SWC_IDS


def _compatible(node, swc):
    kind=node['kind'];code=strip_comments(node['code']);callee=strip_comments(node.get('callee') or node['code'])
    if swc=='SWC-101':
        operator=node.get('operator')
        arithmetic=operator in ('+','-','*','/','%','**','<<','>>') if operator is not None else bool(re.search(r'[+*/%]|(?<![<>=!])-|<<|>>',code)) and not bool(re.search(r'==|!=|<=|>=|(?<!<)<(?!<)|(?<!>)>(?!>)',code))
        return (kind=='BinaryOperation' and arithmetic) or (kind=='Assignment' and (operator in ('+=','-=','*=','/=','%=') if operator is not None else bool(re.search(r'[+*/%-]=',code)))) or (kind=='UnaryOperation' and (operator in ('++','--') if operator is not None else bool(re.search(r'\+\+|--',code)))) or (kind=='FunctionCall' and bool(re.search(r'\.(?:add|sub|mul|div)\b',callee)))
    if swc in ('SWC-104','SWC-105','SWC-107','SWC-112'):
        pattern={'SWC-104':r'\.(?:call|delegatecall|staticcall|send)\b','SWC-105':r'\.(?:call|transfer|send)\b','SWC-107':r'\.\s*(?:call|send|transfer|delegatecall|staticcall|safeTransfer\w*|transferFrom|withdraw|mint|burn|deposit|approve|execute\w*|buy\w*|sell\w*|redeem\w*|exchange\w*|swap\w*)\b|\b(?:_safeMint|_safeTransfer)\s*\(','SWC-112':r'\.delegatecall\b'}[swc]
        return kind=='FunctionCall' and bool(re.search(pattern,callee))
    if swc=='SWC-106':return kind=='FunctionCall' and bool(re.search(r'\b(?:selfdestruct|suicide)\s*\(',code))
    if swc=='SWC-110':return (kind=='FunctionCall' and bool(re.match(r'assert\s*\(',code))) or kind=='IndexAccess'
    if swc=='SWC-123':return kind=='FunctionCall' and bool(re.match(r'require\s*\(',code))
    if swc=='SWC-116':return (kind=='MemberAccess' and bool(re.fullmatch(r'block\s*\.\s*timestamp',code.strip()))) or (kind=='Identifier' and code.strip()=='now')
    if swc=='SWC-111':return bool(re.search(r'\b(?:sha3|suicide)\s*\(|\.callcode\b|msg\.gas|block\.blockhash',code)) and kind in ('FunctionCall','MemberAccess')
    if swc in ('SWC-100','SWC-108','SWC-119','SWC-131','SWC-136'):return kind in ('VariableDeclaration','FunctionDefinition')
    if swc in ('SWC-102','SWC-103'):return kind=='PragmaDirective'
    if swc=='SWC-129':return kind=='Assignment' and bool(re.search(r'=\s*[+-]\s',code))
    if swc=='SWC-133':return kind=='FunctionCall' and bool(re.match(r'abi\.encodePacked\s*\(',code))
    if swc=='SWC-135':return kind in ('BinaryOperation','FunctionCall')
    if swc=='SWC-132':return kind=='FunctionCall' and code.lstrip().startswith('assert(')
    if swc=='SWC-117':return kind=='FunctionCall' and code.lstrip().startswith('keccak256(')
    if swc=='SWC-130':return kind=='FunctionCall' and '\u202e' in node['code']
    return False


def select_targets(nodes, anchor, swc):
    """Require one semantically compatible compiled target; never guess among peers."""
    start,end=anchor['start_line'],anchor['end_line']
    options=[n for n in nodes if n['start_line']<=end and n['end_line']>=start and _compatible(n,swc)]
    snippet=anchor.get('quoted_snippet')
    if snippet:
        text=strip_comments(snippet).strip()
        exact=[n for n in options if strip_comments(n['code']).strip()==text]
        if exact:options=exact
        else:options=[n for n in options if strip_comments(n['code']).strip() in text]
    # Nested syntax for the same operation (legacy call.value etc) has one
    # outer invocation. Peer operations remain ambiguous and are rejected.
    options=[n for n in options if not any(o['start']<=n['start'] and n['end']<=o['end'] and (o['start'],o['end'])!=(n['start'],n['end']) and o['kind']==n['kind'] for o in options)]
    if swc=='SWC-110':
        assertions=[n for n in options if n['kind']=='FunctionCall' and n['code'].lstrip().startswith('assert(')]
        if assertions:options=assertions
    return options if len(options)==1 else []


def group_sources(entries, exclusion_matches, prior_holdouts=None, progress=None):
    """Group full-source clones/project/lineage before target selection or augmentation."""
    parent={};index=CloneIndex();keys=[];excluded=set();holds=defaultdict(set)
    def find(k):
        parent.setdefault(k,k)
        if parent[k]!=k:parent[k]=find(parent[k])
        return parent[k]
    def union(a,b):
        a,b=find(a),find(b);parent[max(a,b)]=min(a,b)
    for entry in entries:
        code=entry['source'];key='source:'+normalized_hash(code);keys.append(key);find(key)
        for project in entry.get('project_keys',[]):union(key,'project:'+project)
        if entry.get('project_key'):union(key,'project:'+entry['project_key'])
        if entry.get('family_key'):union(key,'lineage:'+entry['family_key'])
        union(key,'renamed:'+sha256(lexical_tokens(code,'consistent')))
        for other in index.matches(code):union(key,other)
        index.add(key,code)
        if entry['provenance'].get('ancestor_excluded') or entry['provenance'].get('project_excluded') or exclusion_matches(code):excluded.add(key)
        split=(prior_holdouts or {}).get(normalized_hash(code))
        if split:holds[key].add(split)
        if progress and len(keys)%100==0:progress(dict(stage='deterministic_clone_group_progress',entries=len(keys),total=len(entries)))
    blocked={find(k) for k in excluded};group_holds=defaultdict(set)
    for k,s in holds.items():group_holds[find(k)].update(s)
    groups=sorted({find(k) for k in keys},key=lambda k:sha256(['neural-anchor-20261117',k]));hold=max(1,len(groups)//10) if len(groups)>=3 else 0
    assigned={g:'test' if i<hold else 'validation' if i<2*hold else 'train' for i,g in enumerate(groups)}
    for g,ss in group_holds.items():assigned[g]='test' if 'test' in ss else 'validation'
    return [dict(group_id=sha256(find(k)),excluded=find(k) in blocked,split=assigned[find(k)]) for k in keys]


def compiler_inventory(root):
    return sorted([(tuple(map(int,p.name.removeprefix('solc-v').split('.'))),p) for p in Path(root).glob('solc-v*')])


def compile_source(source, compilers, cache, *, sources=None, filename='contract.sol'):
    """Compile original full bytes and real supplied dependencies, never stubs."""
    from scripts.data.collect_elsa143 import _constraint_matches
    sources=sources or {filename:source}
    if filename not in sources or sources[filename]!=source:raise ValueError('primary source does not match unchanged compiler input')
    content={name:{'content':text} for name,text in sources.items()}
    constraints=re.findall(r'\bpragma\s+solidity\s+([^;]+);',strip_comments(source))
    compatible=[]
    for version,path in compilers:
        try:
            if not constraints or all(_constraint_matches(version,c) for c in constraints):compatible.append((version,path))
        except ValueError:continue
    if not compatible:return None,'no_compatible_cached_compiler'
    inp={'language':'Solidity','sources':content,'settings':{'outputSelection':{'*':{'':['ast']}}}}
    input_hash=sha256(inp)
    binding=dict(input_sha256=input_hash,filename=filename,source_sha256=sha256(source))
    key=sha256(binding);cache=Path(cache);cache.mkdir(parents=True,exist_ok=True);artifact=cache/(key+'.json')
    def validate_cached(result):
        if any(result.get(k)!=v for k,v in binding.items()) or result.get('cache_binding')!=binding:
            raise ValueError('compiler cache binding mismatch')
        if result.get('ast'):
            ast=result['ast'];source_id=result.get('source_id')
            path=Path(result.get('compiler_path',''))
            try:ast_source_id=int(ast['src'].split(':')[2])
            except (KeyError,ValueError,IndexError,AttributeError):ast_source_id=None
            if (result.get('input')!=inp or type(source_id) is not int or ast_source_id!=source_id
                    or ast.get('absolutePath')!=filename or ast.get('nodeType')!='SourceUnit'
                    or path not in [p for _,p in compatible] or not path.is_file()
                    or result.get('compiler_sha256')!=file_sha256(path)):
                raise ValueError('compiler cache binding mismatch for selected AST/source/compiler')
    if artifact.exists():
        result=json.loads(artifact.read_text());validate_cached(result)
        return (result,None) if result.get('ast') else (None,result['error'])
    errors=[]
    for version,path in reversed(compatible):
        try:
            proc=subprocess.run([str(path),'--standard-json'],input=json.dumps(inp).encode(),capture_output=True,timeout=20)
            output=json.loads(proc.stdout);fatal=[e.get('formattedMessage',str(e)) for e in output.get('errors',[]) if e.get('severity')=='error']
            ast=output.get('sources',{}).get(filename,{}).get('ast')
            if not fatal and ast:
                result={**binding,'cache_binding':binding,'ast':ast,'source_id':output['sources'][filename]['id'],'compiler':'.'.join(map(str,version)),'compiler_path':str(path),'compiler_sha256':file_sha256(path),'source_sha256':sha256(source),'input':inp}
                validate_cached(result);atomic_json(artifact,result);return result,None
            errors=fatal
        except (subprocess.TimeoutExpired,ValueError) as error:errors=[str(error)]
        # One compiler satisfying a pragma is enough; incompatible source dialect
        # retries are useful only for unpinned/no-pragma anonymous originals.
        if constraints:break
    atomic_json(artifact,{**binding,'cache_binding':binding,'error':'compile_failed','errors':errors[:4]})
    return None,'compile_failed'


def ast_nodes(source, ast, source_id=0):
    raw=source.encode();result=[];state_ids=set()
    def state_declarations(value):
        if isinstance(value,dict):
            if value.get('nodeType')=='VariableDeclaration' and value.get('stateVariable'):state_ids.add(value['id'])
            for child in value.values():state_declarations(child)
        elif isinstance(value,list):
            for child in value:state_declarations(child)
    state_declarations(ast)
    def references_state(value):
        if isinstance(value,dict):
            return value.get('referencedDeclaration') in state_ids or any(references_state(v) for v in value.values() if isinstance(v,(dict,list)))
        return any(references_state(v) for v in value) if isinstance(value,list) else False
    def visit(node,function=None):
        if isinstance(node,list):
            for x in node:visit(x,function)
            return
        if not isinstance(node,dict):return
        if node.get('nodeType')=='FunctionDefinition':function=node.get('id')
        kind=node.get('nodeType')
        if kind in OPERATION_KINDS|CONTEXT_KINDS and type(node.get('id')) is int:
            try:start,length,sid=map(int,node['src'].split(':'))
            except (KeyError,ValueError):start=length=sid=-1
            if sid==source_id and start>=0 and length>0 and start+length<=len(raw):
                result.append(dict(id=node['id'],kind=kind,start=start,end=start+length,start_line=raw[:start].count(b'\n')+1,end_line=raw[:start+length].count(b'\n')+1,code=raw[start:start+length].decode(errors='replace'),function_ast_id=function,context_only=kind in CONTEXT_KINDS,state_write=kind=='Assignment' and references_state(node.get('leftHandSide')),operator=node.get('operator'),callee=(raw[int(node['expression']['src'].split(':')[0]):sum(map(int,node['expression']['src'].split(':')[:2]))].decode(errors='replace') if kind=='FunctionCall' and isinstance(node.get('expression'),dict) and 'src' in node['expression'] else None)))
        for value in node.values():
            if isinstance(value,(dict,list)):visit(value,function)
    visit(ast)
    return sorted(result,key=lambda n:(n['start'],n['end'],n['id']))


def source_queries(source,nodes,*,snapshot_id,scope_ast_id=None,max_nodes=24,max_code_chars=6500):
    """Enumerate bounded scopes solely from source/AST, with no annotation argument."""
    if not 1<=max_nodes<=24:raise ValueError('max_nodes outside protocol bound')
    by_scope=defaultdict(list)
    for node in nodes:
        # Bare Identifier is useful only for now; other identifiers greatly
        # duplicate actual operations and exhaust the source-only whitelist.
        if node['kind']=='Identifier' and node['code'].strip()!='now':continue
        if node['kind']=='FunctionDefinition':continue
        if scope_ast_id is None or node['function_ast_id']==scope_ast_id:by_scope[node['function_ast_id']].append(node)
    queries=[];raw=source.encode();clean_raw=blank_comment_bytes(raw)
    for scope,items in sorted(by_scope.items(),key=lambda item:-1 if item[0] is None else item[0]):
        for offset in range(0,len(items),max_nodes):
            chunk=items[offset:offset+max_nodes]
            # Source-owned chunk boundaries, chosen before any label is examined.
            a=min(n['start'] for n in chunk);b=max(n['end'] for n in chunk)
            line_a=raw.rfind(b'\n',0,a)+1;line_b=raw.find(b'\n',b);line_b=len(raw) if line_b<0 else line_b
            code=clean_raw[line_a:line_b].decode(errors='replace')
            if len(code)>max_code_chars:continue
            bindings={str(n['id']):dict(file='contract.sol',snapshot_id=snapshot_id,start=n['start'],end=n['end'],kind=n['kind'],function_ast_id=n['function_ast_id'],graph_node_id=None) for n in chunk}
            allowed=[dict(ast_node_id=n['id'],kind=n['kind'],code=blank_comment_bytes(n['code'].encode()).decode(errors='replace'),sink_kind=('state_write' if n.get('state_write') else 'external_call' if n['kind']=='FunctionCall' and re.search(r'\.(?:call|send|transfer)\b',n.get('callee') or n['code']) else None),context_only=n['context_only']) for n in chunk]
            queries.append(freeze_query(dict(task='map_report',tool='public_annotation',rule_id='',description='',code=code,allowed_swc_ids=list(ALLOWED_SWC_IDS),allowed_nodes=allowed,file='contract.sol',snapshot_id=snapshot_id,scope_ast_id=scope,parent_report_ids=[],bindings=bindings,builder_options=dict(max_nodes=max_nodes,max_code_chars=max_code_chars),inventory_audit=dict(total_scope_nodes=sum(n['function_ast_id']==scope for n in nodes),excluded_nodes=sum(n['function_ast_id']==scope for n in nodes)-len(items),truncated_nodes=max(0,len(items)-len(chunk)),source_start=line_a,source_end=line_b))))
    return queries


def training_row(query,target,provenance):
    if not parse_anchor_prediction(canonical_json(target),query)['valid']:raise ValueError('impossible AST/SWC target')
    return dict(id=sha256([query['id'],target,provenance.get('finding_id')]),query=query,target=target,messages=anchor_messages(query)+[dict(role='assistant',content=canonical_json(target))],provenance=dict(provenance))


def bind_annotation_query(query, *, finding_id, description, swc=None):
    result=dict(query,rule_id=str(finding_id),description=description,parent_report_ids=[str(finding_id)])
    if swc is not None:result['allowed_swc_ids']=[swc]
    return freeze_query(result)

class AdmissionGate:
    """Read-only authoritative ELSA index plus anonymous function containment.

    Unknown anonymous upstream identities remain an explicit limitation, not a
    claim that lexical screening proves semantic/project independence.
    """
    def __init__(self,root,index):
        from contract_evidence.data.public_corpus import ExclusionIndex
        self.root=Path(root);self.index=ExclusionIndex(index)
        summary=self.index.summary()
        if summary.get('scope_kind')!='explicit_exclusion':raise ValueError('explicit ELSA exclusion index required')
        scope=self.root/'datasets/elsa-exclusion-scope.json'
        if summary.get('scope_manifest',{}).get('sha256')!=file_sha256(scope):raise ValueError('stale ELSA exclusion scope')
        self.fragments={};self.references=[];self.projects={};self.cache={}
        for row in self.index.connection.execute('select locator from sources order by id'):
            path=self.root/row['locator']
            if not path.is_file():continue
            source=path.read_text(errors='replace');tokens=lexical_tokens(source,'anonymous');text=' '.join(tokens)
            self.references.append((row['locator'],text,len(tokens)))
            for project in source_project_keys(source):self.projects[project]=row['locator']
            for i,t in enumerate(tokens):
                if t not in ('function','constructor','fallback','receive'):continue
                try:start=tokens.index('{',i)
                except ValueError:continue
                if ';' in tokens[i:start]:continue
                depth=1;end=start+1
                while end<len(tokens) and depth:depth+=(tokens[end]=='{')-(tokens[end]=='}');end+=1
                if end-i>=40:self.fragments.setdefault(' '.join(tokens[i:end]),row['locator'])
    def matches(self,source):
        h=sha256(source)
        if h in self.cache:return self.cache[h]
        hits=self.index.matches(source)
        if not hits:
            for project in source_project_keys(source):
                if project in self.projects:hits=[dict(method='original_project_provenance',locator=self.projects[project],project=project)];break
        if not hits:
            tokens=lexical_tokens(source,'anonymous');text=' '.join(tokens)
            for fragment,locator in self.fragments.items():
                if fragment in text:hits=[dict(method='function_containment_anonymous_tokens',locator=locator)];break
            if not hits and len(tokens)>=50:
                for locator,reference,n in self.references:
                    if n>=len(tokens) and text in reference:hits=[dict(method='source_contained_in_elsa',locator=locator)];break
        self.cache[h]=hits
        return hits


def source_project_keys(source):
    keys=[]
    for url in re.findall(r'https?://[^\s*<>"\']+',source):
        match=re.search(r'(?:github\.com|raw\.githubusercontent\.com)/([^/]+)/([^/#?\s]+)',url,re.I)
        if match:
            key='repo:'+'/'.join(match.groups()).removesuffix('.git').lower()
            if key!='repo:smartcontractsecurity/swc-registry':keys.append(key)
    return sorted(set(keys))


def read_public_entries(root,swc_inventory,sft,forge):
    """Read original public bytes; old corpora supply holdout constraints only."""
    from contract_evidence.data.small_model_public_sft import TASKS,forge_entries
    import yaml
    root=Path(root);entries=[]
    inventory=json.loads(Path(swc_inventory).read_text())
    swc=root/'datasets/external/SWC-registry-neural-20261117'
    acquisition=json.loads((swc/'acquisition.json').read_text())
    for item in inventory:
        path=swc/item['path'];source=path.read_text();fp=fingerprint(source)
        if fp['source_sha256']!=item['source_sha256']:raise ValueError('SWC source changed')
        family=path.parent.relative_to(swc).as_posix()
        for label in item['labels']:
            label['description']=yaml.safe_load((swc/label['yaml']).read_text()).get('description','')
        entries.append(dict(source=source,filename=path.name,sources={p.name:p.read_text() for p in path.parent.glob('*.sol')},labels=item['labels'],anchors=[],category=None,family_key='historical-swc:'+family,project_keys=source_project_keys(source),provenance=dict(label_quality='historical_swc_case',annotation_source_type='historical_swc_yaml',source_file=str(path),source_sha256=fp['source_sha256'],corpus_revision=acquisition.get('revision'),source_license='MIT repository; original per-source notices retained in acquisition',ancestor_excluded=not item['provisionally_disjoint'],project_provenance='historical curated independent cases; observed original @source repositories grouped',original_case=item['path'])))
    mechanism_by_family=defaultdict(list)
    for entry in entries:
        for label in entry['labels']:mechanism_by_family[(entry['family_key'],label['swc'])].append(mechanism_description(label.get('description','')))
    for entry in entries:
        for label in entry['labels']:
            choices=mechanism_by_family[(entry['family_key'],label['swc'])]
            label['description']=min(choices,key=lambda text:(len(text),text))
    sft=Path(sft);acquisition=json.loads((sft/'acquisition.json').read_text());hashes={x['path']:x['sha256'] for x in acquisition['files']}
    for task,category in TASKS.items():
        rel=f'data/sft/sft_{task}.json';path=sft/rel
        if file_sha256(path)!=hashes[rel]:raise ValueError('SFT acquisition hash changed')
        for i,row in enumerate(json.loads(path.read_text())):
            if not re.match(r'^\s*1\.',row.get('output','')):continue
            source=row.get('input','')
            entries.append(dict(source=source,category=category,anchors=None,explanation=row['output'],project_keys=source_project_keys(source),provenance=dict(label_quality='published_sft_candidate_annotation',annotation_source_type='published_sft_candidate_annotation',source_file=str(path),source_file_sha256=hashes[rel],row_index=i,finding_id=f'published-sft:{task}:{i}',corpus_repository=acquisition['repository'],corpus_revision=acquisition['revision'],source_license='unspecified upstream dataset/source license; authorized local weak-supervision research only; no redistribution',project_provenance='anonymous input; original repository/revision unknown',original_explanation=row['output'])))
    graph_paths=list((root/'datasets/external/FORGE-Curated/flatten/vfp-vuln').glob('*.json'))+list((root/'datasets/external/FORGE-Artifacts/derived-pairs-v2').glob('*.json'))
    metadata=list((root/'datasets/external/FORGE-Curated/dataset-curated/findings').rglob('*.json'))+list((root/'datasets/external/FORGE-Artifacts/dataset/results').rglob('*.json'))
    if Path(forge).exists():
        for entry in forge_entries(forge,graph_paths,metadata):
            entry['provenance']['source_license']='original per-source notice; audit/source acquisition metadata retained; local research only'
            entries.append(entry)
    return entries


def prior_holdouts(directories):
    result={}
    for directory in directories:
        directory=Path(directory)
        if not (directory/'source-groups.jsonl').exists():continue
        assigned={r['group_id']:r['assigned_split'] for r in map(json.loads,(directory/'selection.jsonl').read_text().splitlines())}
        for row in map(json.loads,(directory/'source-groups.jsonl').read_text().splitlines()):
            split=assigned.get(row['group_id'])
            if split in ('validation','test'):
                key=row['normalized_source_sha256'];result[key]='test' if split=='test' or result.get(key)=='test' else 'validation'
    return result


def _proxy_description(entry):
    # Public finding prose may be weak input. Remove source comments/paths,
    # annotation line numbers, and explicit SWC target strings from the prose.
    text=entry.get('explanation') or entry['provenance'].get('original_explanation') or entry['provenance'].get('title') or 'Public finding requests review of the annotated source mechanism.'
    text=re.sub(r'https?://\S+|\b\S+\.(?:sol|json|yaml)(?::\S*)?|SWC-\d+|\b(?:lines?|L)\s*\d+(?:\s*(?:and|to|-)\s*\d+)*','',text,flags=re.I)
    return text[:1800].strip()


def assemble(entries,groups,output,compilers,tokenizer,tokenizer_identity,max_length=3072):
    from contract_evidence.data.small_model_public_sft import extract_anchors
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    rows=defaultdict(list);ledger=[];source_records=[];seen=set();seen_queries={};compiler_counts=Counter()
    for i,(entry,group) in enumerate(zip(entries,groups)):
        context=dict(entry_index=i,source_sha256=sha256(entry['source']),group_id=group['group_id'],source_file=entry['provenance'].get('source_file'),row_index=entry['provenance'].get('row_index'))
        if group['excluded']:
            ledger.append(dict(reason='elsa_source_project_ancestor_clone_component',**context));continue
        # Unlabelled FORGE sources participate in group/exclusion propagation only.
        if not entry.get('labels') and not entry.get('category'):
            ledger.append(dict(reason='unlabelled_not_safe_control',**context));continue
        compiled,error=compile_source(entry['source'],compilers,output/'compiler',sources=entry.get('sources'),filename=entry.get('filename','contract.sol'))
        compiler_counts[error or 'ok']+=1
        if error:ledger.append(dict(reason=error,**context));continue
        nodes=ast_nodes(entry['source'],compiled['ast'],compiled['source_id'])
        queries=source_queries(entry['source'],nodes,snapshot_id=context['source_sha256'])
        # These hintless sink whitelists are also enumerated before labels. The
        # public corpus contains no observed three-tool-silence assertion.
        sink_nodes=[n for n in nodes if n.get('state_write') or n['kind']=='FunctionCall' and re.search(r'\.(?:call|send|transfer)\b',n.get('callee') or n['code'])]
        blind_queries=[freeze_query(dict(q,task='propose_blind_spot',tool='none')) for q in source_queries(entry['source'],sink_nodes,snapshot_id=context['source_sha256'])]
        source_records.append(dict({**context,**group},compiler=compiled['compiler'],compiler_sha256=compiled['compiler_sha256'],source_quality=entry['provenance']['label_quality'],query_count=len(queries)))
        annotations=[]
        if entry.get('labels'):
            for label in entry['labels']:
                finding=f"historical-swc:{entry['provenance']['original_case']}:{label['swc']}"
                if is_explicit_zero(label):annotations.append((None,label['swc'],finding,True))
                elif type(label.get('count')) is int and label['count']>0:
                    for line in label['lines']:annotations.append((dict(start_line=line,end_line=line,method='historical_yaml_line'),label['swc'],finding+':'+str(line),False))
        else:
            anchors=entry.get('anchors')
            if anchors is None:anchors=extract_anchors(entry['source'],entry['explanation'],entry['category'])
            if not anchors:ledger.append(dict(reason='no_source_corroborated_public_anchor',**context));continue
            for j,anchor in enumerate(anchors):annotations.append((anchor,entry['category'],str(entry['provenance'].get('finding_id',f"forge:{entry['provenance'].get('vfp_path')}:{entry['provenance'].get('original_filename')}"))+':'+str(j),False))
        for anchor,swc,finding,zero in annotations:
            if swc not in ALLOWED_SWC_IDS:ledger.append(dict(reason='outside_standard_swc_vocabulary',finding_id=finding,**context));continue
            if zero:
                # A public class-count-zero can supervise abstention for this
                # request only; vocabulary/prompt policy matches positives.
                options=[(q,dict(swc_id=None,ast_node_id=None)) for q in queries[:1]]
            else:
                targets=select_targets(nodes,anchor,swc)
                if not targets:ledger.append(dict(reason='ambiguous_or_incompatible_actual_ast_target',finding_id=finding,anchor=anchor,**context));continue
                target=targets[0]
                options=[(q,dict(swc_id=swc,ast_node_id=target['id'])) for q in queries if str(target['id']) in q['bindings']]
                if not options:ledger.append(dict(reason='target_outside_source_only_query_budget',finding_id=finding,**context));continue
            for query,target in options:
                public_id='' if entry.get('labels') else str(entry['provenance'].get('row_index',entry['provenance'].get('finding_id','')))
                description=SWC_MECHANISM_TITLES[swc] if entry.get('labels') else _proxy_description(entry)
                public_query=bind_annotation_query(query,finding_id=public_id,description=mechanism_description(description))
                provenance={**entry['provenance'],**context,'finding_id':finding,'compiler':compiled['compiler'],'compiler_sha256':compiled['compiler_sha256'],'compiler_input_sha256':compiled['input_sha256'],'compiler_primary_filename':compiled['filename'],'compiler_source_id':compiled['source_id'],'compiler_cache_key':sha256(compiled['cache_binding']),'group_id':group['group_id'],'assigned_split':group['split'],'annotation_anchor':anchor,'annotated_swc_id':swc,'explicit_scoped_zero':zero,'native_analyzer_report':False,'observed_three_tool_silence':False,'full_source_compiled_unchanged':True,'training_view':'public_finding_proxy','target_context_only':False if zero else next(n for n in query['allowed_nodes'] if n['ast_node_id']==target['ast_node_id'])['context_only']}
                row=training_row(public_query,target,provenance)
                if public_query['id'] in seen_queries:
                    ledger.append(dict(reason='duplicate_query_one_retained_target',finding_id=finding,**context));continue
                signature=sha256([normalized_hash(entry['source']),target,query['allowed_nodes']])
                if signature in seen:continue
                try:encoded=encode_anchor_training_row(row,tokenizer,max_length)
                except ValueError as error:
                    if 'max_length' not in str(error):raise
                    ledger.append(dict(reason='actual_token_budget',finding_id=finding,**context));continue
                seen.add(signature);seen_queries[public_query['id']]=target;row['provenance']['sequence_tokens']=len(encoded['input_ids']);rows[group['split']].append(row)
                # Hintless is a separate training view of the same public label;
                # never evidence that three actual tools succeeded silently.
                if not zero and not next(n for n in query['allowed_nodes'] if n['ast_node_id']==target['ast_node_id'])['context_only']:
                    blind=next((q for q in blind_queries if str(target['ast_node_id']) in q['bindings']),None)
                    hintless=blind or freeze_query(dict(query,task='map_report',tool='none',rule_id='',description='',parent_report_ids=[]))
                    if hintless['id'] in seen_queries:continue
                    alternate=training_row(hintless,target,dict(provenance,training_view='hintless_public_hypothesis'))
                    try:encoded=encode_anchor_training_row(alternate,tokenizer,max_length)
                    except ValueError:continue
                    seen_queries[hintless['id']]=target
                    alternate['provenance']['sequence_tokens']=len(encoded['input_ids']);rows[group['split']].append(alternate)
        if i%50==0:print(json.dumps(dict(stage='compiling_and_grounding',entry=i,counts={s:len(r) for s,r in rows.items()},compiler=dict(compiler_counts))),flush=True)
    for split in ('train','validation','test'):
        (output/(split+'.jsonl')).write_text(''.join(json.dumps(r,sort_keys=True)+'\n' for r in sorted(rows[split],key=lambda r:r['id'])))
    for name,records in [('rejections',ledger),('source-groups',source_records)]:
        (output/(name+'.jsonl')).write_text(''.join(json.dumps(r,sort_keys=True)+'\n' for r in records))
    manifest=dict(schema='elsa-neural-anchors-public-v1',protocol='neural-anchors-v1',compiler_binding_schema='primary-source-v2',training_ready=tokenizer_identity['kind']=='actual',tokenizer=tokenizer_identity,counts={s:len(rows[s]) for s in ('train','validation','test')},group_counts={s:len({r['provenance']['group_id'] for r in rows[s]}) for s in rows},category_counts={s:dict(Counter(r['target']['swc_id'] or 'paired_null' for r in rows[s])) for s in rows},quality_counts={s:dict(Counter(r['provenance']['label_quality'] for r in rows[s])) for s in rows},distinct_full_sources=len({r['provenance']['source_sha256'] for rr in rows.values() for r in rr}),compiler_counts=dict(compiler_counts),rejections=dict(Counter(r['reason'] for r in ledger)),outputs={s:{'sha256':file_sha256(output/(s+'.jsonl'))} for s in ('train','validation','test')},settings=dict(max_length=max_length,split='connected original source/project/ancestor/full-source and near-clone groups before source-only whitelist/annotation augmentation; preserve historical public holdouts',annotation_proxies=True,native_analyzer_reports=0,observed_three_tool_silence=0),limitations=['Public labels are hypotheses, not exploitability or safety gold. Published SFT weak annotations may be wrong, including patched compiler semantics.','Anonymous SFT original source/project/revision/licenses unknown; observable lexical/project/ancestor screening cannot establish semantic independence against all unidentified rewrites.','Historical SWC root MIT and original notices retained upstream; third-party notices not exhaustively resolved; local research only, no original-source/model redistribution.','FORGE published extracted labels retain original quality; source-to-original audited revision is not universally independently verified.','Hintless examples do not assert observed three-tool silence. Count-zero controls restrict only the supplied annotated class.','No ELSA evaluation labels, old adapter, old windows or old training messages are optimization inputs.'])
    manifest['task_counts']={s:dict(Counter(r['query']['task'] for r in rows[s])) for s in rows}
    manifest['training_view_counts']={s:dict(Counter(r['provenance']['training_view'] for r in rows[s])) for s in rows}
    manifest['unique_public_findings']=len({r['provenance']['finding_id'] for rr in rows.values() for r in rr})
    manifest['unique_source_target_pairs']=len({sha256([r['provenance']['source_sha256'],r['target']]) for rr in rows.values() for r in rr})
    manifest['context_target_rows']=sum(r['provenance']['target_context_only'] for rr in rows.values() for r in rr)
    manifest['explicit_scoped_zero_rows']=sum(r['provenance']['explicit_scoped_zero'] for rr in rows.values() for r in rr)
    manifest['actual_token_lengths']={s:dict(min=min((r['provenance']['sequence_tokens'] for r in rows[s]),default=0),max=max((r['provenance']['sequence_tokens'] for r in rows[s]),default=0),total=sum(r['provenance']['sequence_tokens'] for r in rows[s])) for s in rows}
    atomic_json(output/'manifest.json',manifest);return manifest
