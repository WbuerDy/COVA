"""Conservative public audit-to-candidate preparation, with auditable exclusions."""
from collections import Counter, defaultdict
from collections.abc import Mapping
import hashlib
import json
from pathlib import Path
import re

from contract_evidence.common.schema import digest, source_digest
from contract_evidence.learning.small_model_schema import candidate_messages, strip_comments

QUESTIONS = {
    'SWC-101': 'Could this arithmetic operation overflow or underflow?',
    'SWC-104': 'Could an unchecked call result permit an unintended state change?',
    'SWC-105': 'Could an unauthorized caller withdraw Ether?',
    'SWC-107': 'Could this operation permit reentrancy?',
    'SWC-114': 'Could transaction ordering permit front-running?',
    'SWC-116': 'Could manipulation of the block timestamp affect this operation?',
    'SWC-120': 'Could predictable randomness affect this operation?',
    'SWC-128': 'Could this operation exceed the block gas limit and deny service?',
    'short_address': 'Could a short ABI input alter decoded arguments?',
}


def map_category(finding):
    """Do not map generic access control, numeric errors, or all DoS into SWCs."""
    codes = set(re.findall(r'CWE-\d+', json.dumps(finding.get('category', {}))))
    title = finding.get('title', '').lower()
    mechanism=(title+' '+finding.get('description','').lower())
    if codes & {'CWE-190', 'CWE-191'}:
        if re.search(r'\b(?:overflows?|overflowing|underflows?|underflowing)\b',mechanism):return 'SWC-101'
        return None
    if 'CWE-1265' in codes and re.search(r'reentran|re-entran', title): return 'SWC-107'
    if 'CWE-252' in codes and re.search(r'unchecked|not checked|not check|return value', title): return 'SWC-104'
    if re.search(r'front[ -]?run|frontrun|transaction order', title): return 'SWC-114'
    if codes & {'CWE-834', 'CWE-400', 'CWE-407', 'CWE-770', 'CWE-1325'} and re.search(r'unbounded|block gas limit|gas limit exceeded', title): return 'SWC-128'
    if codes & {'CWE-330', 'CWE-338', 'CWE-335'} and re.search(r'random|predictab', title): return 'SWC-120'
    if re.search(r'short.address', title): return 'short_address'
    # No automatic CWE-284 -> SWC-105 or timestamp-variable -> SWC-116 mapping.
    return None


def _tokens(source, rename=False):
    tokens = re.findall(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[A-Za-z_$][\w$]*|0x[0-9a-fA-F]+|\d+|[^\s]', strip_comments(source))
    if rename:
        reserved = set('contract function public private external internal returns return if else require assert revert for while mapping uint address bool true false memory storage calldata payable view pure event emit new'.split())
        tokens = ['ID' if re.fullmatch(r'[A-Za-z_$][\w$]*', t) and t not in reserved else t for t in tokens]
    return tokens


def normalized_hash(source):
    return digest(_tokens(source))


def _shingles(source):
    tokens = _tokens(source, rename=True)
    if len(tokens) < 80: return set()
    return {tuple(tokens[i:i+7]) for i in range(len(tokens)-6)}


def near_clone(a, b):
    x, y = _shingles(a), _shingles(b)
    if not x or not y: return False
    overlap = len(x & y)
    return overlap / min(len(x), len(y)) >= .90 and overlap >= 12


class CloneIndex:
    def __init__(self):
        self.exact = defaultdict(set)
        self.inverted = defaultdict(set)
        self.shingles = {}

    def matches(self, source):
        result = set(self.exact.get(normalized_hash(source), ()))
        shingles = _shingles(source)
        counts = Counter(i for s in shingles for i in self.inverted.get(s, ()))
        result.update(i for i, n in counts.items() if n >= 12 and n / min(len(shingles), len(self.shingles[i])) >= .90)
        return result

    def add(self, key, source):
        self.exact[normalized_hash(source)].add(key)
        s = _shingles(source); self.shingles[key] = s
        for v in s: self.inverted[v].add(key)


def _functions(source, name):
    clean = strip_comments(source)
    # Strings cannot introduce braces or fake function declarations.
    clean = re.sub(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*' ''', lambda m: ' '*len(m[0]), clean, flags=re.X)
    spans = []
    for m in re.finditer(r'\bfunction\s+' + re.escape(name) + r'\s*\(', clean):
        brace = clean.find('{', m.end()); semi = clean.find(';', m.end())
        if brace < 0 or (semi >= 0 and semi < brace): continue
        depth = 1; end = brace+1
        while end < len(clean) and depth:
            depth += (clean[end] == '{') - (clean[end] == '}'); end += 1
        if depth == 0: spans.append((clean.count('\n',0,m.start())+1,clean.count('\n',0,end)+1))
    return spans


def resolve_location(location, sources):
    """Resolve only filename plus numeric span or a unique concrete function."""
    m = re.fullmatch(r'(.+?\.sol)(?:::(\w+)(?:\([^#]*\))?)?(?:#(?:L?(\d+)(?:-L?(\d+))?)?)?', location.strip())
    if not m: raise ValueError('unsupported_location_format')
    file, function, start, end = m.groups()
    matches = [k for k in sources if k == file or k.endswith('/'+file) or file.endswith('/'+k)]
    if len(matches) != 1: raise ValueError('ambiguous_or_missing_filename')
    file=matches[0]; source=sources[file]; lines=source.splitlines()
    spans = _functions(source, function) if function else []
    if function and len(spans) != 1: raise ValueError('ambiguous_or_missing_function')
    if start:
        start=int(start); end=int(end or start)
        if not 1 <= start <= end <= len(lines): raise ValueError('line_bounds')
        if function and not (spans[0][0] <= start <= end <= spans[0][1]): raise ValueError('function_range_mismatch')
    elif function: start,end=spans[0]
    else: raise ValueError('filename_only_location')
    if not ''.join(strip_comments(source).splitlines()[start-1:end]).strip(): raise ValueError('blank_anchor')
    selected='\n'.join(strip_comments(source).splitlines()[start-1:end])
    if not re.search(r'[A-Za-z_$][\w$]*',selected):raise ValueError('structurally_unrelated_anchor')
    if not any(a<=start<=end<=b for name in re.findall(r'\bfunction\s+(\w+)\s*\(',strip_comments(source)) for a,b in _functions(source,name)):
        raise ValueError('anchor_outside_concrete_function')
    return file,start,end


def validate_anchor(location,source,start,end,finding,category):
    """Require a concrete relevant function and a category operation at the span."""
    clean=strip_comments(source);lines=clean.splitlines()
    names={name for name in re.findall(r'\bfunction\s+(\w+)\s*\(',clean)
           if any(a<=start<=end<=b for a,b in _functions(source,name))}
    if len(names)!=1:raise ValueError('ambiguous_function_correspondence')
    name=next(iter(names))
    explicit=re.search(r'\.sol::(\w+)',location)
    if explicit and explicit[1]!=name:raise ValueError('function_correspondence_mismatch')
    text=finding.get('title','')+' '+finding.get('description','')
    if not explicit and not re.search(r'\b'+re.escape(name)+r'\b',text):
        raise ValueError('unconfirmed_function_correspondence')
    operation='\n'.join(lines[start-1:end])
    operation=re.sub(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*' ''',lambda m:' '*len(m[0]),operation,flags=re.X)
    operation=re.sub(r'\bfunction\s+\w+\s*\([^)]*\)[^{]*\{','',operation)
    patterns={
        'SWC-101':r'(?:\+\+|--|\+=|-=|\*=|/=|<<|>>|[+*/%]|\w\s*-\s*\w|\.(?:add|sub|mul|div)\s*\()',
        'SWC-104':r'\.(?:call|delegatecall|staticcall|send|transfer|transferFrom|approve)\b',
        'SWC-107':r'(?:\.\s*\w+\s*(?:\{|\()|\b(?:_safeMint|_safeTransfer|safeTransfer|safeTransferFrom|onERC\w+)\s*\()',
        'SWC-114':r'(?:\w\s*\(|\w\s*(?:=|\+=|-=))',
        'SWC-116':r'block\.timestamp|\bnow\b',
        'SWC-120':r'block\.(?:timestamp|prevrandao|difficulty|number)|\bblockhash\s*\(|\bkeccak256\s*\(',
        'SWC-128':r'\b(?:for|while)\s*\(|\b\w+\.length\b',
        'SWC-105':r'\.(?:call|transfer|send)\b',
        'short_address':r'msg\.data|\bcalldatasize\b|\bcalldataload\b',
    }
    if not re.search(patterns[category],operation):raise ValueError('missing_category_operation_at_anchor')
    return {'function':name,'category_operation_checked':True,'explicit_function':bool(explicit)}


def source_windows(source, window_lines=80, overlap=20):
    """Blind windows; selecting positive windows never changes their boundaries."""
    lines=strip_comments(source).splitlines()
    for start in range(0,len(lines),window_lines-overlap):
        yield start+1,'\n'.join(lines[start:start+window_lines])


def original_forge_pairs(result_paths, corpus_root):
    """Adapt explicit original FORGE locations; leave vague prose unlabelled."""
    root=Path(corpus_root).resolve();pairs=[];rejected=[]
    for path in sorted(map(Path,result_paths)):
        record=json.loads(path.read_text());info=record.get('project_info',{})
        findings=[f for f in record.get('findings',[]) if map_category(f) and str(f.get('severity','')).lower() in ('medium','high','critical')]
        if not findings:continue
        commits=info.get('commit_id',[]);commits=[commits] if isinstance(commits,str) else commits
        if not commits or any(not re.fullmatch(r'[a-fA-F0-9]{40}',str(c)) for c in commits):
            rejected.append({'reason':'unknown_audited_revision','result_path':str(path),'finding_count':len(findings)});continue
        sources={}
        for directory in info.get('project_path',{}).values():
            if not isinstance(directory,str):continue
            folder=(root/'dataset'/directory).resolve()
            if not folder.is_relative_to(root/'dataset/contracts'):continue
            for file in sorted(folder.rglob('*.sol')):
                sources[str(file.relative_to(root/'dataset'))]=file.read_text(errors='replace')
        if not sources:
            rejected.append({'reason':'missing_paired_source','result_path':str(path),'finding_count':len(findings)});continue
        for finding in findings:
            text=finding.get('location','');text='; '.join(text) if isinstance(text,list) else str(text)
            locations=[]
            # Explicit path/file mentions with ranges or one named function only.
            mentions=list(re.finditer(r'[\w./()-]+\.sol',text))
            for i,m in enumerate(mentions):
                file=m[0].lstrip('./');suffix=text[m.end():mentions[i+1].start() if i+1<len(mentions) else len(text)]
                available=[k for k in sources if k.endswith('/'+file) or k==file]
                if len(available)!=1:continue
                file=available[0]
                functions=set(re.findall(r'\bfunction\s*:?\s*`?([A-Za-z_$][\w$]*)|\b([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*`?\s*(?:function|method)?|\b`?([A-Za-z_$][\w$]*)`?\s+(?:function|method)\b',suffix))
                names={name for group in functions for name in group if name}
                if len(names)>1:continue
                qualifier='::'+next(iter(names)) if names else ''
                ranges=list(re.finditer(r'(?:[#:]\s*L?|\bL|[Ll]ines?\s+)(\d+)(?:\s*-\s*L?(\d+))?',suffix))
                if ranges:
                    for r in ranges:locations.append(file+qualifier+'#'+r[1]+('-'+r[2] if r[2] else ''))
                elif qualifier:locations.append(file+qualifier)
            if not locations:
                rejected.append({'reason':'unsupported_original_location','result_path':str(path),'finding_id':finding.get('id'),'location':text});continue
            # Retain only the exact paired files, never audit prose or inferred anchors.
            selected={}
            for loc in locations:
                for file,source in sources.items():
                    if loc.startswith(file+'#') or loc.startswith(file+'::'):selected[file]=source
            adapted=dict(finding,location=sorted(set(locations)))
            pairs.append({'vfp_id':'original-'+digest([str(path),finding.get('id')])[:16],
                          'project_name':Path(record.get('path',path.name)).name,'affected_files':selected,
                          'findings':[adapted],'original_result_path':str(path),'original_result_sha256':source_digest(path.read_text())})
    return pairs,rejected


def _evaluation_sources(roots):
    for root in roots:
        root=Path(root)
        for p in sorted(root.rglob('*.sol')):
            yield str(p),p.read_text(errors='replace')
        for p in sorted(root.rglob('records.json')):
            rows=json.loads(p.read_text())
            if isinstance(rows,dict): rows=rows.get('records',[])
            for i,row in enumerate(rows):
                if isinstance(row.get('source'),str): yield f'{p}#{i}/source',row['source']
                # Evidence dependencies may be embedded independently of the primary source.
                def walk(obj,pointer):
                    if isinstance(obj,dict):
                        for k,v in obj.items():
                            if (k in ('source','source_code','content') or k.endswith('.sol')) and isinstance(v,str) and re.search(r'\b(?:pragma solidity|contract |library |interface )',v):
                                yield pointer+'/'+k,v
                            elif isinstance(v,(dict,list)): yield from walk(v,pointer+'/'+k)
                    elif isinstance(obj,list):
                        for j,v in enumerate(obj):yield from walk(v,pointer+'/'+str(j))
                yield from walk(row,f'{p}#{i}')


def sequence_token_count(messages,tokenizer):
    if tokenizer is None:raise ValueError('An actual tokenizer is required')
    encoded=tokenizer.apply_chat_template(messages,tokenize=True,return_dict=False)
    if isinstance(encoded,Mapping):encoded=encoded['input_ids']
    return len(encoded)


def local_tokenizer_identity(tokenizer,directory,revision):
    """Bind the actual local vocabulary/configuration and chat template to a revision."""
    if not re.fullmatch(r'[a-fA-F0-9]{40}',str(revision)):raise ValueError('Tokenizer revision must be pinned to a full commit')
    directory=Path(directory)
    files={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(directory.iterdir())
           if p.is_file() and (p.name.startswith(('tokenizer','special_tokens','added_tokens')) or p.name in ('vocab.json','merges.txt','tokenizer.model'))}
    if not files or not tokenizer.chat_template:raise ValueError('Tokenizer files and actual chat template are required')
    return {'kind':'actual','directory':str(directory),'revision':revision,'files':files,
            'chat_template_sha256':source_digest(tokenizer.chat_template)}


def prepare_dataset(vfp_paths, metadata_paths, exclusion_roots, output, revision, max_tokens=4096, tokenizer=None,tokenizer_identity=None):
    """Write positive-only project/clone-disjoint JSONL and full rejection ledger."""
    if tokenizer is None:raise ValueError('An actual tokenizer is required; no training-ready byte-estimate mode exists')
    identity=tokenizer_identity
    if (not isinstance(identity,dict) or identity.get('kind') not in ('actual','test') or not identity.get('revision')
        or not identity.get('files') or identity.get('chat_template_sha256')!=source_digest(getattr(tokenizer,'chat_template',''))):
        raise ValueError('A matching pinned tokenizer identity with files and chat-template hashes is required')
    if identity['kind']=='actual' and not re.fullmatch(r'[a-fA-F0-9]{40}',str(identity['revision'])):raise ValueError('Actual tokenizer identity revision must be a full commit')
    output=Path(output)
    if output.exists() and any(output.iterdir()): raise ValueError('Refusing to overwrite existing dataset artifacts')
    output.mkdir(parents=True,exist_ok=True)
    metadata=defaultdict(list)
    for p in metadata_paths:
        d=json.loads(Path(p).read_text());metadata[Path(d.get('path',str(p))).name].append(d.get('project_info',{}))
    exclusions=CloneIndex(); exclusion_count=0; exclusion_unique=set()
    for key,src in _evaluation_sources(exclusion_roots):
        h=normalized_hash(src);exclusion_count+=1
        if h not in exclusion_unique:exclusions.add(key,src);exclusion_unique.add(h)
    parents={}; rejection=Counter(); ledger=[]; rows=[]; seen=set(); clone=CloneIndex(); source_cache={}; mapped=Counter();exclusion_hits=[]
    def find(x):
        parents.setdefault(x,x)
        if parents[x]!=x:parents[x]=find(parents[x])
        return parents[x]
    def union(a,b):
        a,b=find(a),find(b);parents[max(a,b)]=min(a,b)
    def reject(reason,**context):
        rejection[reason]+=1;ledger.append({'reason':reason,**context})
    for path in sorted(map(Path,vfp_paths)):
        vfp=json.loads(path.read_text());project=vfp.get('project_name','');meta=metadata.get(Path(project).name,[])
        if len(meta)!=1:reject('missing_or_ambiguous_project_metadata',vfp=str(path));continue
        info=meta[0];project_key='report:'+project;find(project_key)
        urls=info.get('url',[]);urls=[urls] if isinstance(urls,str) else urls
        for url in urls:
            if isinstance(url,str) and url.startswith(('https://github.com/','http://github.com/')):
                parts=url.rstrip('/').removesuffix('.git').lower().split('/')
                if len(parts)>=5:union(project_key,'repo:'+'/'.join(parts[3:5]))
        sources=vfp.get('affected_files',{})
        for filename,raw in sources.items():
            h=normalized_hash(raw)
            if h not in source_cache:
                matched=clone.matches(raw)
                clone.add(project_key+'|'+h,raw)
                # Index identifiers are tied back to their project below.
                for other in matched:union(project_key,other.split('|')[0])
                source_cache[h]=(project_key,exclusions.matches(raw))
            else:union(project_key,source_cache[h][0])
            if source_cache[h][1]:
                exclusion_hits.append({'project_key':project_key,'original_filename':filename,'normalized_source_sha256':h,'evaluation_matches':sorted(source_cache[h][1])})
        for finding in vfp.get('findings',[]):
            context={'vfp':vfp.get('vfp_id',path.name),'finding_id':finding.get('id')}
            if str(finding.get('severity','')).lower() not in ('medium','high','critical'):
                reject('severity',**context);continue
            category=map_category(finding)
            if category is None:reject('unmapped_category',**context);continue
            mapped[category]+=1
            locations=finding.get('location',[])
            if isinstance(locations,str):locations=[locations]
            if not locations:reject('missing_locations',**context)
            for loc in locations:
                try:
                    filename,start,end=resolve_location(loc,sources)
                    anchor=validate_anchor(loc,sources[filename],start,end,finding,category)
                except ValueError as e:reject(str(e),location=loc,**context);continue
                raw=sources[filename];h=normalized_hash(raw)
                windows=[(s,w) for s,w in source_windows(raw) if s<=start<=end<=s+len(w.splitlines())-1]
                if not windows:reject('anchor_outside_bounded_window',location=loc,**context);continue
                window_start,window=windows[0]
                key=(project_key,source_digest(raw),filename,window_start,category,start,end)
                if key in seen:reject('duplicate_finding_window',location=loc,**context);continue
                seen.add(key)
                target={'category':category,'file':'contract.sol','start_line':start,'end_line':end,'question':QUESTIONS[category]}
                messages=candidate_messages(window,start_line=window_start)
                messages.append({'role':'assistant','content':json.dumps({'candidates':[target]},sort_keys=True)})
                tokens=sequence_token_count(messages,tokenizer)
                if tokens>max_tokens:reject('token_budget',tokens=tokens,location=loc,**context);continue
                row={'id':digest([h,window_start,category,start,end]),'group_id':project_key,'source':window,'filename':'contract.sol','start_line':window_start,'targets':[target],'messages':messages,
                     'provenance':{'corpus_revision':revision,'vfp_path':str(path),'vfp_sha256':source_digest(path.read_text()),'original_result_path':vfp.get('original_result_path'),'original_result_sha256':vfp.get('original_result_sha256'),'project':project,'project_info':info,'original_filename':filename,'finding_id':finding.get('id'),'original_location':loc,'raw_source_sha256':source_digest(raw),'normalized_source_sha256':h,'visible_source_sha256':source_digest(window),'messages_sha256':digest(messages),'sequence_tokens':tokens,'token_measurement':'chat_template','anchor_validation':anchor}}
                rows.append(row)
    merged={};merged_project_unions=0
    for row in rows:
        key=(row['provenance']['visible_source_sha256'],row['start_line'])
        support={k:row['provenance'][k] for k in ('vfp_path','vfp_sha256','finding_id','original_location','original_result_path','original_result_sha256','original_filename','raw_source_sha256','normalized_source_sha256','project','project_info','corpus_revision','anchor_validation')}
        support.update(target=dict(row['targets'][0]),project_key=row['group_id'])
        if key not in merged:
            row['id']=digest(key);row['provenance']['supporting_findings']=[];merged[key]=row
        else:
            existing=merged[key]
            if find(existing['group_id'])!=find(row['group_id']):merged_project_unions+=1
            union(existing['group_id'],row['group_id'])
            for target in row['targets']:
                if target not in existing['targets']:existing['targets'].append(target)
        merged[key]['provenance']['supporting_findings'].append(support)
    excluded_components=defaultdict(list)
    for hit in exclusion_hits:excluded_components[find(hit['project_key'])].append(hit)
    rows=[]
    for row in merged.values():
        component=find(row['group_id'])
        if component in excluded_components:
            reject('evaluation_connected_component',row_id=row['id'],project=row['provenance']['project'],matches=excluded_components[component]);continue
        row['targets'].sort(key=lambda t:(t['start_line'],t['end_line'],t['category']))
        row['messages'][-1]['content']=json.dumps({'candidates':row['targets']},sort_keys=True)
        tokens=sequence_token_count(row['messages'],tokenizer)
        if tokens>max_tokens:reject('merged_token_budget',row_id=row['id'],tokens=tokens);continue
        row['provenance']['messages_sha256']=digest(row['messages']);row['provenance']['sequence_tokens']=tokens
        rows.append(row)
    for row in rows:
        row['group_id']=digest(find(row['group_id']))
        for support in row['provenance']['supporting_findings']:
            support['group_id']=digest(find(support['project_key']))
    groups=sorted({r['group_id'] for r in rows},key=lambda g:digest(['forge-v1-seed-20261112',g]))
    n_hold=max(1,int(len(groups)*.1)) if len(groups)>=3 else 0
    split={g:('test' if i<n_hold else 'validation' if i<2*n_hold else 'train') for i,g in enumerate(groups)}
    counts={};category_counts={}
    for name in ('train','validation','test'):
        chosen=sorted((r for r in rows if split[r['group_id']]==name),key=lambda r:r['id'])
        (output/(name+'.jsonl')).write_text(''.join(json.dumps(r,sort_keys=True,ensure_ascii=False)+'\n' for r in chosen))
        counts[name]=len(chosen);category_counts[name]=dict(Counter(t['category'] for r in chosen for t in r['targets']))
    manifest={'schema':'elsa-public-candidates-v2','training_ready':identity['kind']=='actual','tokenizer':identity,'revision':revision,'counts':counts,'group_count':len(groups),'merged_project_unions':merged_project_unions,'excluded_component_count':len(excluded_components),'evaluation_source_hits':exclusion_hits,'category_counts':category_counts,'mapped_finding_entries':dict(mapped),'rejections':dict(rejection),'evaluation_source_count':exclusion_count,'evaluation_unique_hashes':len(exclusion_unique),'exclusion_roots':list(map(str,exclusion_roots)),
        'settings':{'positive_only':True,'window_lines':80,'window_overlap':20,'max_tokens':max_tokens,'clone_identifier_normalization':True,'clone_min_tokens':80,'clone_shingle_tokens':7,'clone_min_shared_shingles':12,'clone_shorter_containment':.9,'split_seed':'forge-v1-seed-20261112','split':'connected repository/project/exact/near-clone groups; deterministic 10% test and 10% validation with minimum one each for >=3 groups'},
        'limitations':['Positive-only and partial category coverage: omitted windows are unlabelled, never safe negatives.','Audit positions and CWE labels are externally extracted, not independently re-audited; category text, concrete function and operation correspondence are required but do not prove an exploit.','Audited commit metadata does not independently prove the paired source checkout is that exact commit.','Numeric-only ranges require a named enclosing function corroborated by finding text and a category operation at the exact span; this deliberately rejects uncertain anchors.','80-line blind windows may omit distant state or function context; spans crossing all windows are rejected.','Identifier-normalized 7-token shingle containment can conservatively remove shared libraries; clones below 80 tokens and semantic rewrites may evade near-clone exclusion.'],
        'outputs':{n:{'sha256':hashlib.sha256((output/(n+'.jsonl')).read_bytes()).hexdigest()} for n in counts}}
    (output/'rejections.jsonl').write_text(''.join(json.dumps(x,sort_keys=True)+'\n' for x in ledger))
    (output/'manifest.json').write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
    return manifest
