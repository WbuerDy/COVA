"""Source-backed public SFT candidates; annotations are hypotheses, never audit gold."""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re

from contract_evidence.common.schema import digest, source_digest
from contract_evidence.data.small_model_data import (CloneIndex, QUESTIONS, _evaluation_sources, _functions,
    _tokens, normalized_hash, sequence_token_count, source_windows)
from contract_evidence.learning.small_model_schema import candidate_messages, strip_comments

TASKS = {'reentrancy':'SWC-107', 'integeroverflow':'SWC-101', 'timestamp':'SWC-116'}
OPERATIONS = {
    # A member name/property is not an invocation. Legacy gas/value options
    # must be followed by the actual call's opening parenthesis as well.
    'SWC-107': (r'\.\s*(?:call|send|transfer|delegatecall|staticcall|safeTransfer\w*|transferFrom|withdraw|mint|burn|deposit|approve|execute\w*|buy\w*|sell\w*|redeem\w*|exchange\w*|swap\w*)\b\s*'
                r'(?:\(|\{[^{}]*\}\s*\(|(?:\.\s*(?:value|gas)\s*\((?:[^()]|\([^()]*\))*\)\s*)+\()'
                r'|\b(?:_safeMint|_safeTransfer)\s*\('),
    'SWC-101': r'\+\+|--|\+=|-=|\*=|/=|<<|>>|[+*/%]|\w\s*-\s*\w|\.(?:add|sub|mul|div)\s*\(',
    'SWC-116': r'\bblock\s*\.\s*timestamp\b|\bnow\b',
}
RISK = {'SWC-107':r'reentran|re-entran|external call|low.level call|call\.value',
        'SWC-101':r'overflow|underflow|arithmetic',
        'SWC-116':r'timestamp|\bnow\b|miner|time manipul'}
STRINGS = re.compile(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*' ''', re.X)


def executable(source):
    return STRINGS.sub(lambda m:' '*len(m[0]), strip_comments(source))


def affirmative(text):
    return not re.search(r'\b(?:not (?:directly )?vulnerable|non.vulnerable|does not (?:make|contain)|doesn.t (?:make|contain)|no (?:reentrancy|vulnerabilit)|unlikely to|is safe|are safe|protected against|if\b[^.]*\b(?:made|were|would)|not susceptible)\b', text, re.I)


def extract_anchors(source, explanation, category):
    """Locate exact unique operation quotes, otherwise an explicitly accused function."""
    if category not in TASKS.values() or not re.match(r'^\s*1\.', explanation): return []
    clean = strip_comments(source); code = executable(source)
    functions = [(name,a,b) for name in set(re.findall(r'\bfunction\s+(\w+)\s*\(',code))
                 for a,b in _functions(source,name)]
    sentences=re.split(r'(?<=[.!?])\s+(?=[A-Z])|;|\n',explanation)
    denied={name for name,_,_ in functions if any(re.search(r'\b'+re.escape(name)+r'\b',sentence) and not affirmative(sentence) for sentence in sentences)}
    anchors = []
    # Only short quote pairs: prose apostrophes are not source quotations.
    quotes = list(re.finditer(r'`([^`\n]{2,500})`|\x27([^\x27\n]{2,500})\x27|"([^"\n]{2,500})"', explanation))
    for match in quotes:
        snippet = next(x for x in match.groups() if x is not None).strip()
        if not re.search(r'[();=+*/%\[\]{}]|\w\s*-\s*\w', snippet): continue
        if clean.count(snippet) != 1 or source.count(snippet) != 1: continue
        offset = clean.find(snippet)
        start = clean.count('\n',0,offset)+1; end = clean.count('\n',0,offset+len(snippet))+1
        spans = [(name,a,b) for name,a,b in functions if a<=start<=end<=b]
        if len(spans)!=1 or spans[0][0] in denied or not re.search(OPERATIONS[category], code[offset:offset+len(snippet)]): continue
        # Do not accept explicitly exonerated/hypothetical quoted statements.
        context = explanation[max(explanation.rfind('. ',0,match.start())+2,0):explanation.find('. ',match.end()) if '. ' in explanation[match.end():] else len(explanation)]
        if not affirmative(context): continue
        anchors.append({'start_line':start,'end_line':end,'method':'exact_unique_operation_quote',
                        'function':spans[0][0], 'quoted_snippet':snippet})
    if anchors:
        unique = {(a['start_line'],a['end_line']):a for a in anchors}
        return sorted(unique.values(),key=lambda a:(a['start_line'],a['end_line']))
    for name in sorted({f[0] for f in functions}):
        spans = _functions(source,name)
        if len(spans)!=1 or name in denied: continue
        attributed = False
        for sentence in sentences:
            named = re.search(r'(?:\bfunction\s+[`\x27"]?'+re.escape(name)+r'\b|\b'+re.escape(name)+r'(?:\s*\([^)]*\))?[`\x27"]?\s+(?:function|method)\b|\b'+re.escape(name)+r'\s*\([^)]*\))',sentence)
            if named and re.search(RISK[category],sentence,re.I) and affirmative(sentence):
                before=sentence[max(0,named.start()-200):named.start()]
                after=sentence[named.end():named.end()+200]
                related=(re.search(r'\b(?:in|within|via|through|of|by)\b[^.;]{0,90}$',before,re.I)
                         or re.search(r'\b(?:uses?|utilizes?|contains?|allows?|performs?|makes?|calls?|updates?|transfers?|vulnerab\w*|susceptib\w*|can|could|risks?|potential|lacks?|reentran\w*|overflow\w*|underflow\w*|reli\w*|external|timestamp|miner)\b',after,re.I))
                if related and not re.search(r'merely mentioned|unrelated',sentence,re.I):
                    attributed=True; break
        if not attributed: continue
        start,end=spans[0]
        body='\n'.join(code.splitlines()[start-1:end])
        body=re.sub(r'\bfunction\s+\w+\s*\([^)]*\)[^{]*\{','',body)
        if re.search(OPERATIONS[category],body):
            anchors.append({'start_line':start,'end_line':end,'method':'unique_attributed_function','function':name})
    return anchors


def public_sft_entries(directory):
    """Read only three explicit positive tasks, retaining source-only graph entries."""
    directory=Path(directory); acquisition=json.loads((directory/'acquisition.json').read_text())
    hashes={f['path']:f['sha256'] for f in acquisition['files']}
    entries=[]; ledger=[]
    for task,category in TASKS.items():
        relative=f'data/sft/sft_{task}.json'; path=directory/relative
        file_hash=hashlib.sha256(path.read_bytes()).hexdigest()
        if hashes.get(relative)!=file_hash: raise ValueError('Acquisition hash mismatch: '+relative)
        for index,row in enumerate(json.loads(path.read_text())):
            context={'source_file':str(path),'source_file_sha256':file_hash,'row_index':index}
            if not re.match(r'^\s*1\.', row.get('output','')):
                ledger.append({'reason':'nonpositive_annotation_not_safe_negative',**context}); continue
            source=row.get('input',''); anchors=extract_anchors(source,row['output'],category)
            provenance={**context,'annotation_source_type':'published_sft_candidate_annotation',
                'label_quality':'published_sft_candidate_annotation','corpus_repository':acquisition['repository'],
                'corpus_revision':acquisition['revision'],'original_explanation':row['output'],
                'project_provenance':'unknown; anonymous source, project independence unverified',
                'audited_source_revision':None,'source_quality':'published SFT input; source repository/revision unknown',
                'contract_family_names':re.findall(r'\bcontract\s+(\w+)',executable(source))}
            entries.append({'source':source,'category':category,'anchors':anchors,'provenance':provenance})
            if not anchors:ledger.append({'reason':'no_unambiguous_affirmative_operation_anchor',**context})
    return entries,ledger


def forge_entries(directory, graph_vfp_paths=(), metadata_paths=()):
    """Recover original snapshots/supports, then discard the pilot's split assignment."""
    directory=Path(directory);entries=[];projects={}
    for split in ('train','validation','test'):
        for line in (directory/(split+'.jsonl')).read_text().splitlines():
            row=json.loads(line)
            for support in row['provenance']['supporting_findings']:
                vfp=json.loads(Path(support['vfp_path']).read_text())
                source=vfp['affected_files'][support['original_filename']]
                if source_digest(source)!=support['raw_source_sha256']:raise ValueError('FORGE source binding changed')
                t=support['target']
                projects[support['project']]='forge-component:'+support['group_id']
                provenance={**support,'annotation_source_type':'public_audit_candidate_annotation',
                    'label_quality':'public_audit_candidate_annotation','source_quality':'FORGE paired audit source',
                    'project_provenance':'known report/repository metadata; checkout commit correspondence not independently verified',
                    'original_pilot_directory':str(directory)}
                entries.append({'source':source,'category':t['category'],
                    'anchors':[{'start_line':t['start_line'],'end_line':t['end_line'],'method':'reviewed_forge_anchor',**support['anchor_validation']}],
                    'project_key':'forge-component:'+support['group_id'],'provenance':provenance})
    metadata=defaultdict(list)
    for path in metadata_paths:
        record=json.loads(Path(path).read_text())
        metadata[Path(record.get('path',str(path))).name].append(record.get('project_info',{}))
    for path in sorted(map(Path,graph_vfp_paths)):
        record=json.loads(path.read_text());project=record.get('project_name','')
        project_key=projects.get(project,'forge-report:'+project)
        keys=[]
        for info in metadata.get(Path(project).name,[]):
            urls=info.get('url',[]);urls=[urls] if isinstance(urls,str) else urls
            for url in urls:
                if isinstance(url,str) and url.startswith(('https://github.com/','http://github.com/')):
                    parts=url.rstrip('/').removesuffix('.git').lower().split('/')
                    if len(parts)>=5:keys.append('repo:'+'/'.join(parts[3:5]))
        for filename,source in record.get('affected_files',{}).items():
            entries.append({'source':source,'category':None,'anchors':[],'project_key':project_key,'project_keys':keys,
                'provenance':{'annotation_source_type':'unlabelled_forge_paired_source_graph_only',
                    'vfp_path':str(path),'vfp_sha256':source_digest(path.read_text()),'project':project,
                    'original_filename':filename,'source_quality':'unlabelled paired source used only for common graph exclusion'}})
    return entries


def assemble_corpus(entries, initial_ledger, exclusion_roots, output, tokenizer, tokenizer_identity, max_tokens=4096, train_cap=500, prior_holdout_source_splits=None):
    """Group before exclusion/splitting, aggregate targets, then cap balanced training."""
    identity=tokenizer_identity
    if not isinstance(identity,dict) or identity.get('kind') not in ('test','actual') or not identity.get('files') or not identity.get('revision') or identity.get('chat_template_sha256')!=source_digest(getattr(tokenizer,'chat_template','')):
        raise ValueError('Matching actual pinned tokenizer identity required')
    if identity['kind']=='actual' and not re.fullmatch('[a-fA-F0-9]{40}',identity['revision']):raise ValueError('Unpinned tokenizer')
    output=Path(output)
    if output.exists() and any(output.iterdir()):raise ValueError('Refusing to overwrite existing corpus')
    output.mkdir(parents=True,exist_ok=True)
    ledger=list(initial_ledger);parents={}; index=CloneIndex();eval_index=CloneIndex();sources={};hits=[]
    def find(x):
        parents.setdefault(x,x)
        if parents[x]!=x:parents[x]=find(parents[x])
        return parents[x]
    def union(a,b):
        a,b=find(a),find(b);parents[max(a,b)]=min(a,b)
    eval_count=0;eval_hashes=set()
    for key,source in _evaluation_sources(exclusion_roots):
        eval_count+=1;h=normalized_hash(source)
        if h not in eval_hashes:eval_index.add(key,source);eval_hashes.add(h)
    # Every supplied positive source participates, including rejected localization rows.
    for entry in entries:
        raw=entry['source'];h=normalized_hash(raw);key='source:'+h;entry['_key']=key;find(key)
        if entry.get('project_key'):union(key,entry['project_key'])
        for project in entry.get('project_keys',[]):union(key,project)
        if h not in sources:
            for other in index.matches(raw):union(key,other)
            index.add(key,raw);sources[h]=raw
            matches=eval_index.matches(raw)
            if matches:hits.append({'source_key':key,'normalized_source_sha256':h,'evaluation_matches':sorted(matches)})
        # Exact identifier-normalized full-source families also catch short renamed copies.
        union(key,'family:'+digest(_tokens(raw,rename=True)))
    staged={}
    for entry in entries:
        raw=entry['source'];h=normalized_hash(raw)
        for anchor in entry['anchors']:
            start,end=anchor['start_line'],anchor['end_line']
            windows=[(s,w) for s,w in source_windows(raw) if s<=start<=end<=s+len(w.splitlines())-1]
            context={'source_key':entry['_key'],'category':entry['category'], 'anchor':anchor,
                     'source_file':entry['provenance'].get('source_file',entry['provenance'].get('vfp_path')),
                     'row_index':entry['provenance'].get('row_index')}
            if not windows:ledger.append({'reason':'anchor_outside_bounded_window',**context});continue
            ws,window=windows[0];key=(source_digest(window),ws)
            target={'category':entry['category'],'file':'contract.sol','start_line':start,'end_line':end,'question':QUESTIONS[entry['category']]}
            support={**entry['provenance'],'target':target,'extraction':anchor,'source_key':entry['_key'],
                     'raw_source_sha256':source_digest(raw),'normalized_source_sha256':h}
            if key not in staged:
                staged[key]={'id':digest(key),'group_id':entry['_key'],'source':window,'filename':'contract.sol',
                    'start_line':ws,'targets':[],'provenance':{'raw_source_sha256':source_digest(raw),
                    'normalized_source_sha256':h,'visible_source_sha256':source_digest(window),'supporting_findings':[]}}
            row=staged[key];union(row['group_id'],entry['_key'])
            if target not in row['targets']:row['targets'].append(target)
            if support not in row['provenance']['supporting_findings']:row['provenance']['supporting_findings'].append(support)
    staged_window_index=CloneIndex()
    for row in staged.values():
        for other in staged_window_index.matches(row['source']):union(row['group_id'],staged[other]['group_id'])
        staged_window_index.add((row['provenance']['visible_source_sha256'],row['start_line']),row['source'])
        matches=eval_index.matches(row['source'])
        if matches:hits.append({'source_key':row['group_id'],'match_scope':'visible_window','normalized_visible_source_sha256':normalized_hash(row['source']),'evaluation_matches':sorted(matches)})
    excluded={find(h['source_key']) for h in hits}
    rows=[];redundancy={};per_source=defaultdict(list);window_index=CloneIndex();window_findings={}
    # Prefer audited and smaller windows, never choose an overlapping window for the same finding.
    priority=lambda r:(not any(s['annotation_source_type']=='public_audit_candidate_annotation' for s in r['provenance']['supporting_findings']),len(r['source']),r['id'])
    for row in sorted(staged.values(),key=priority):
        component=find(row['group_id']);context={'row_id':row['id'],'source_key':row['group_id']}
        if component in excluded:ledger.append({'reason':'evaluation_connected_component',**context});continue
        row['group_id']=digest(component)
        row['targets'].sort(key=lambda t:(t['start_line'],t['end_line'],t['category']))
        # Equal normalized window content and relative finding positions are one example.
        signature=digest([_tokens(row['source'],rename=True),[(t['category'],t['start_line']-row['start_line'],t['end_line']-row['start_line']) for t in row['targets']]])
        if signature in redundancy:
            ledger.append({'reason':'redundant_renamed_finding_window','retained_row_id':redundancy[signature],**context});continue
        finding_signatures={digest([t['category'],_tokens('\n'.join(row['source'].splitlines()[t['start_line']-row['start_line']:t['end_line']-row['start_line']+1]),rename=True)]) for t in row['targets']}
        duplicate_windows=[other for other in window_index.matches(row['source']) if finding_signatures<=window_findings[other]]
        if duplicate_windows:
            ledger.append({'reason':'redundant_near_clone_finding_window','retained_row_id':sorted(duplicate_windows)[0],**context});continue
        full_hashes={digest(_tokens(sources[s['normalized_source_sha256']],rename=True)) for s in row['provenance']['supporting_findings']}
        prior=[p for h in full_hashes for p in per_source[h]]
        if any(len(per_source[h])>=2 for h in full_hashes) or any(any(a['category']==b['category'] and max(a['start_line'],b['start_line'])<=min(a['end_line'],b['end_line']) for a in row['targets'] for b in p['targets']) for p in prior):
            ledger.append({'reason':'source_window_cap_or_overlapping_finding',**context});continue
        row['messages']=candidate_messages(row['source'],start_line=row['start_line'])+[{'role':'assistant','content':json.dumps({'candidates':row['targets']},sort_keys=True)}]
        tokens=sequence_token_count(row['messages'],tokenizer)
        if tokens>max_tokens:ledger.append({'reason':'token_budget','sequence_tokens':tokens,**context});continue
        redundancy[signature]=row['id']
        for h in full_hashes:per_source[h].append(row)
        window_index.add(row['id'],row['source']);window_findings[row['id']]=finding_signatures
        for support in row['provenance']['supporting_findings']:support['group_id']=row['group_id']
        row['provenance'].update(sequence_tokens=tokens,token_measurement='actual_chat_template' if identity['kind']=='actual' else 'synthetic_test',messages_sha256=digest(row['messages']))
        rows.append(row)
    groups=sorted({r['group_id'] for r in rows},key=lambda g:digest(['public500-v1-20261112',g]))
    hold=max(1,int(len(groups)*.1)) if len(groups)>=3 else 0
    splits={g:'test' if i<hold else 'validation' if i<2*hold else 'train' for i,g in enumerate(groups)}
    preserved=defaultdict(set)
    for source_hash,prior_split in (prior_holdout_source_splits or {}).items():
        if prior_split not in ('validation','test'):raise ValueError('Prior assignments must be holdouts')
        key='source:'+source_hash
        if key in parents:
            group=digest(find(key))
            if group in splits:preserved[group].add(prior_split)
    # Corrections must not pull prior holdout components into the training cap.
    split_overrides=[]
    for group,names in sorted(preserved.items()):
        assigned='test' if 'test' in names else 'validation'
        if splits[group]!=assigned:split_overrides.append({'group_id':group,'hash_split':splits[group],'preserved_split':assigned})
        splits[group]=assigned
    train=[r for r in rows if splits[r['group_id']]=='train'];eligible_train=len(train)
    # Retain all rare audited categories first; round-robin categories, one source before second.
    categories=Counter(t['category'] for r in train for t in r['targets'])
    rare={'SWC-104','SWC-105','SWC-114','SWC-120','SWC-128','short_address'}
    selected=[];seen_sources=set();queues=defaultdict(list)
    for r in sorted(train,key=lambda r:(digest(['cap500',r['id']]))):
        category=min({t['category'] for t in r['targets']},key=lambda c:(categories[c],c))
        queues[category].append(r)
    forced=[r for r in train if any(t['category'] in rare for t in r['targets'])]
    for r in sorted(forced,key=lambda r:r['id']):
        if len(selected)<train_cap:selected.append(r);seen_sources.add(r['provenance']['normalized_source_sha256'])
    chosen={r['id'] for r in selected}
    for pass_index in (0,1):
        progress=True
        while len(selected)<train_cap and progress:
            progress=False
            for category in sorted(queues,key=lambda c:(categories[c],c)):
                options=[r for r in queues[category] if r['id'] not in chosen and (pass_index or r['provenance']['normalized_source_sha256'] not in seen_sources)]
                if options and len(selected)<train_cap:
                    r=options[0];selected.append(r);chosen.add(r['id']);seen_sources.add(r['provenance']['normalized_source_sha256']);progress=True
    selection=[];chosen={r['id'] for r in selected}
    for r in rows:
        assigned=splits[r['group_id']];retained=assigned!='train' or r['id'] in chosen
        selection.append({'row_id':r['id'],'group_id':r['group_id'],'assigned_split':assigned,'selected':retained,
                          'reason':'retained' if retained else 'deterministic_category_source_balanced_training_cap'})
    kept=[r for r in rows if splits[r['group_id']]!='train' or r['id'] in chosen]
    counts={};category_counts={};group_counts={}
    for name in ('train','validation','test'):
        subset=sorted([r for r in kept if splits[r['group_id']]==name],key=lambda r:r['id'])
        (output/(name+'.jsonl')).write_text(''.join(json.dumps(r,sort_keys=True)+'\n' for r in subset))
        counts[name]=len(subset);group_counts[name]=len({r['group_id'] for r in subset})
        category_counts[name]=dict(Counter(t['category'] for r in subset for t in r['targets']))
    manifest={'schema':'elsa-public-candidates-500-v1','training_ready':identity['kind']=='actual','counts':counts,
        'category_counts':category_counts,'group_counts':group_counts,'tokenizer':identity,'eligible_training_before_cap':eligible_train,
        'eligible_windows_before_cap':len(rows),'preserved_holdout_components':len(preserved),'preserved_holdout_split_overrides':split_overrides,'distinct_full_sources':len({s['normalized_source_sha256'] for r in kept for s in r['provenance']['supporting_findings']}),
        'targets':sum(len(r['targets']) for r in kept),'supporting_annotations':sum(len(r['provenance']['supporting_findings']) for r in kept),
        'annotation_source_counts':dict(Counter(s['annotation_source_type'] for r in kept for s in r['provenance']['supporting_findings'])),
        'rejections':dict(Counter(r['reason'] for r in ledger)), 'evaluation_source_count':eval_count,
        'evaluation_unique_source_count':len(eval_hashes),'evaluation_source_hits':hits,'excluded_components':len(excluded),
        'exclusion_roots':list(map(str,exclusion_roots)), 'input_annotations':len(entries),'input_distinct_normalized_sources':len(sources),
        'settings':{'positive_only':True,'max_tokens':max_tokens,'window_lines':80,'window_overlap':20,'max_windows_per_source':2,'train_cap':train_cap,
            'split_seed':'public500-v1-20261112','holdout_group_fraction_each':.1,'split_policy':'connected source/project/full-source and visible-window exact/near-clone groups before deterministic cap; no holdout reassignment',
            'selection_policy':'all available rare-category rows first, category round-robin, one source before second; exactly cap if sufficient training rows',
            'clone_policy':'Task1 identifier-normalized 7-token shingle >=90% shorter containment with >=12 shared shingles and >=80 tokens; exact renamed token families including short sources',
            'redundancy_policy':'equal renamed visible code/relative targets or near-clone windows with equal normalized located operations; no overlapping same-category findings across renamed full sources; at most two windows/full-source family'},
        'limitations':['Published SFT labels and explanations can be factually wrong; candidate annotations are not independently audited gold.',
            'Anonymous SFT source project/repository/commit provenance is unknown; project independence is unverified. Connected source and clone families are observable proxies only.',
            'Positive-only: nonpositive annotations and other windows are not safe negative labels; only observed categories are covered.',
            'Known FORGE project groups reuse reviewed pilot project/repository components, then all recovered raw snapshots are regrouped with SFT before splitting.',
            'Source graph covers supplied positive SFT inputs (including localization rejects), reviewed FORGE snapshots, and all explicitly supplied FORGE paired files including unlabelled files; anonymous nonpositive rows and unknown upstream files are outside project exclusion coverage.',
            'Conservative lexical anchor attribution checks relevance, not exploitability. Blind 80-line windows can omit distant context.',
            'Clone matching cannot prove semantic uniqueness or detect all semantic rewrites; near-clone source groups may retain distinct located findings with nonidentical windows.'],
        'outputs':{n:{'sha256':hashlib.sha256((output/(n+'.jsonl')).read_bytes()).hexdigest()} for n in counts}}
    for filename,items in [('rejections.jsonl',ledger),('selection.jsonl',selection),('exclusions.jsonl',hits),('source-groups.jsonl',[{'source_key':e['_key'],'group_id':digest(find(e['_key'])),'raw_source_sha256':source_digest(e['source']),'normalized_source_sha256':normalized_hash(e['source']),'family_sha256':digest(_tokens(e['source'],rename=True)),'project_key':e.get('project_key'),'project_keys':e.get('project_keys',[]),'annotation_source_type':e['provenance'].get('annotation_source_type'),'source_file':e['provenance'].get('source_file',e['provenance'].get('vfp_path')),'row_index':e['provenance'].get('row_index'),'original_filename':e['provenance'].get('original_filename'),'excluded_component':find(e['_key']) in excluded} for e in entries])]:
        (output/filename).write_text(''.join(json.dumps(r,sort_keys=True)+'\n' for r in items))
    (output/'manifest.json').write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
    return manifest
