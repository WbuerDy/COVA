"""Resolve numbered source observations to operations in a verified compiler snapshot."""
from collections import defaultdict
from hashlib import sha256
import re

from contract_evidence.common.taxonomy import SMARTBUGS_FAMILIES
from contract_evidence.learning.small_model_schema import strip_comments
from contract_evidence.source.alignment_scopes import ScopeIdentityError, function_owner_id, verified_ast_context
from contract_evidence.source.source_index import _attrs, _node_kind
from .native_review import concrete_operation

ORIGIN = 'source_first_14b'
ORDER = {k:i for i,k in enumerate(('state_write','external_call','loop_guard','asset_arith'))}
OWNERS = {'FunctionDefinition','ModifierDefinition'}
CORE = {'state_write','external_call'}


def _name(raw):
    attr = _attrs(raw)
    if attr.get('isConstructor'):
        return 'constructor'
    return attr.get('name') or attr.get('kind') or ('fallback' if _node_kind(raw)=='FunctionDefinition' else '')


def _binding(unit, ident):
    ctx,source,path = unit.ctx,unit.source,unit.path
    node = ctx['nodes'][ident]
    lo,hi=node['start'],node['end']
    owner=function_owner_id(node,ctx['nodes'])
    return dict(file=path,snapshot_id=ctx['snapshot_id'],compilation_id=ctx['compilation_id'],
                ast_id=ident,function_ast_id=owner,owner=owner,line=node['lines'][0],lines=node['lines'],
                start=lo,end=hi,quote=source[lo:hi],concrete=concrete_operation(ctx['raw'][ident]))


def _bound_graph(graph, unit):
    nodes=graph.get('nodes',{})
    ctx=unit.ctx
    by_id={}
    for key,n in nodes.items():
        p=ctx['nodes'].get(n.get('ast_id'))
        if p and n.get('file')==unit.path and n.get('snapshot_id')==ctx['snapshot_id'] and (
                n.get('start'),n.get('end'))==(p['start'],p['end']) and (
                n.get('compilation_id',ctx['compilation_id'])==ctx['compilation_id']):
            by_id[key]=p['id']
    adjacent=defaultdict(set)
    for e in graph.get('edges',[]):
        s,t=e.get('source'),e.get('target')
        if e.get('kind') in {'control','data'} and e.get('basis')=='compiler_ast' and s in by_id and t in by_id:
            adjacent[by_id[s]].add(by_id[t])
    return adjacent


class _Unit:
    def __init__(self,path,file,offset,operations,graph):
        self.path,self.source,self.offset=path,file['source'],offset
        index=file['index']
        self.ctx=verified_ast_context(index,source=self.source,snapshot_id=file['snapshot_id'])
        from .universal_op_index import build_universal_op_index
        rebuilt=build_universal_op_index(index,self.ctx,path)
        if operations is not None and operations!=rebuilt:
            raise ValueError('Operation index does not match compiler source')
        operations=rebuilt
        self.operations={}
        self.owners={i:r for i,r in self.ctx['raw'].items() if _node_kind(r) in OWNERS and i in self.ctx['nodes']}
        self.points_by_owner=defaultdict(list)
        for i in self.ctx['nodes']:
            owner=function_owner_id(self.ctx['nodes'][i],self.ctx['nodes'])
            if owner is not None:
                self.points_by_owner[owner].append(i)
        for row in operations:
            site=_binding(self,row['ast_id'])
            if any(row.get(k)!=site[k] for k in ('file','snapshot_id','compilation_id','start','end','function_ast_id','lines','quote')):
                raise ValueError('Operation index does not match compiler source')
            self.operations[row['ast_id']]=row
        self.deps=_bound_graph(graph,self)

    def allowed(self, operation, name):
        ids={operation['function_ast_id'],*operation.get('entry_ast_ids',[])}
        return any(_name(self.owners.get(i,{}))==name for i in ids)

    def under_branch(self, ident, owner):
        nodes,raw=self.ctx['nodes'],self.ctx['raw']
        while ident in nodes and ident!=owner:
            if _node_kind(raw[ident]) in {'IfStatement','ForStatement','WhileStatement','DoWhileStatement',
                                         'Conditional','TryStatement','TryCatchClause'}:
                return True
            ident=nodes[ident].get('parent_id')
        return ident!=owner

    def entry_effect(self, owner, ops):
        nodes=self.ctx['nodes']
        paths=[]
        for p in ops:
            ident=p['ast_id'];effect_owner=p['function_ast_id']
            if p['op_kind'] not in CORE:
                continue
            if effect_owner==owner:
                paths.append((p['start'],self.under_branch(ident,owner),ident))
            else:
                calls={r['ast_id'] for r in p.get('incoming_call_sites',[])
                       if r['kind']=='internal' and r['function_ast_id']==owner and r['ast_id'] in nodes}
                if len(calls)==1:
                    call=calls.pop()
                    paths.append((nodes[call]['start'],self.under_branch(call,owner) or
                                  self.under_branch(ident,effect_owner),ident))
        paths.sort()
        if len(paths)==1 or (paths and not paths[0][1] and paths[0][0]!=paths[1][0]):
            return paths[0][2]
        return None

    def primary(self, line, name, *, scopes=None):
        ops=[s for s in self.operations.values() if (
            self.allowed(s,name) if scopes is None else s['function_ast_id'] in scopes)]

        def rank(s):
            return (ORDER[s['op_kind']],s['line']!=line,s['end']-s['start'],s['start'],s['ast_id'])

        exact=[s for s in ops if s['line']<=line<=s['end_line']]
        # A reported guard line requests a nearby controlling effect if one is justified.
        exact_core=[s for s in exact if s['op_kind'] in CORE]
        if exact_core:
            return min(exact_core,key=rank),1,None
        bridges=[]
        for ident,owner in self.owners.items():
            if (_name(owner)!=name if scopes is None else ident not in scopes):
                continue
            node=self.ctx['nodes'][ident]
            body=self.ctx['nodes'].get((owner.get('body') or {}).get('id'))
            if body and node['start']<body['start'] and node['lines'][0]<=line<=body['lines'][0]:
                effect=self.entry_effect(ident,ops)
                if effect is not None:
                    bridges.append((0,self.ctx['nodes'][effect]['start'],effect,ident))
        for g in exact:
            if g['op_kind']!='loop_guard':
                continue
            i=g['ast_id'];one=self.deps[i]
            reachable=one|set().union(*(self.deps[x] for x in one))
            for s in ops:
                if s['op_kind'] not in CORE:
                    continue
                controls=i in s.get('enclosing_guard_ast_ids',[])
                if controls or (s['ast_id'] in reachable and s['start']>=g['start']):
                    bridges.append((0 if controls or s['ast_id'] in one else 1,s['start'],s['ast_id'],i))
        if bridges:
            _,_,aid,origin=min(bridges)
            return self.operations[aid],2,origin
        if exact:
            return min(exact,key=rank),1,None
        return None,0,None

    def neighbours(self, primary, name):
        owner=primary['function_ast_id']
        entries={i for i in primary.get('entry_ast_ids',[]) if _name(self.owners.get(i,{}))==name}
        # A common helper or modifier may have multiple entry points. A name can
        # contribute a caller only when this source snapshot resolves it uniquely.
        scopes={owner,*primary.get('one_hop_callees',[])}
        if len(entries)==1:
            scopes.update(entries)
        modifiers=set(primary.get('modifier_ast_ids',[]))
        for fid in scopes:
            for invocation in self.owners.get(fid,{}).get('modifiers',[]):
                ident=invocation.get('modifierName',{}).get('referencedDeclaration')
                if _node_kind(self.owners.get(ident,{}))=='ModifierDefinition':
                    modifiers.add(ident)
        return scopes|modifiers

    def links(self, anchor, origin, requested, name, *, scopes=None, entry=None):
        if scopes is None:
            scopes=self.neighbours(anchor,name)
        seen={anchor['ast_id']};linked=[]
        def add(i,role):
            if i not in seen:
                element=_binding(self,i)
                linked.append(dict(element,role=role))
                seen.add(i)
        if origin is not None:
            add(origin,'snapped_from_guard_or_entry_signature')
        for number in requested:
            local=number-self.offset
            if not 1<=local<=len(self.source.split('\n')):
                continue
            candidates=[]
            for scope in scopes:
                for i in self.points_by_owner.get(scope,[]):
                    if i in seen:
                        continue
                    n=self.ctx['nodes'][i]
                    if n['lines'][0]!=local:
                        continue
                    op=self.operations.get(i)
                    real=concrete_operation(self.ctx['raw'][i])
                    if op or real or _node_kind(self.ctx['raw'][i]) in OWNERS|{'ModifierInvocation','RevertStatement','Return'}:
                        candidates.append((not real,op is None,n['end']-n['start'],n['start'],i))
            if candidates:
                add(min(candidates)[-1],'model_cited_same_scope')
        callsites=[i['ast_id'] for i in anchor.get('incoming_call_sites',[])
                   if i['kind']=='internal' and (i['function_ast_id']==entry if entry is not None
                                                else _name(self.owners.get(i['function_ast_id'],{}))==name)
                   and i.get('ast_id') in self.ctx['nodes']]
        if len(set(callsites))==1 and len(linked)<4:
            add(callsites[0],'resolved_entry_call')
        for i in anchor.get('enclosing_guard_ast_ids',[]):
            if len(linked)>=4:
                break
            if i in self.ctx['nodes'] and function_owner_id(self.ctx['nodes'][i],self.ctx['nodes']) in scopes:
                add(i,'compiler_bound_guard')
        return linked[:4]


def snap_proposals(files, receipt, *, operations=None, graphs=None):
    """Return existing-schema source sites and an audit row for every rejected proposal."""
    raw=receipt.get('proposals', [])
    if not isinstance(raw,list) or len(raw)>3 or receipt.get('source')!=ORIGIN:
        raise ValueError('A source-first receipt must contain at most three proposed operations')
    single=len(files)==1
    manifests=receipt.get('sources',{})
    units=[]
    offset=0
    for path,file in sorted(files.items()):
        count=len(strip_comments(file['source']).split('\n'))
        manifest=receipt if single else manifests.get(path,{})
        if manifest.get('snapshot_id')==file['snapshot_id']:
            try:
                unit=_Unit(path,file,offset,(operations or {}).get(path),(graphs or {}).get(path,{}))
            except ScopeIdentityError:
                unit=None
            if unit and manifest.get('compilation_id')==unit.ctx['compilation_id']:
                units.append((unit,count))
        offset+=count
    selected=[];failed=[];seen_families=set()
    for rank,p in enumerate(raw,1):
        if not isinstance(p,dict):
            failed.append(dict(proposal_rank=rank,status='snap_failed',reason='invalid_proposal'))
            continue
        family=p.get('family')
        line=p.get('primary_line');fn=p.get('function')
        links=p.get('linked_lines',[]);why=p.get('reason')
        start=dict(proposal_rank=rank,family=family,requested_global_line=line)
        if (type(line) is not int or not 1<=line<=offset or not isinstance(family,str) or family not in SMARTBUGS_FAMILIES or family in seen_families
                or not isinstance(fn,str) or not re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$]*',fn.strip())
                or not isinstance(why,str) or not why.strip() or len(why)>400
                or not isinstance(links,list) or len(links)>2 or any(type(i) is not int for i in links)):
            failed.append(dict(start,status='snap_failed',reason='invalid_proposal'))
            continue
        seen_families.add(family)
        matched=next((u for u,n in units if u.offset<line<=u.offset+n),None)
        if matched is None:
            failed.append(dict(start,status='snap_failed',reason='unverified_file_or_compiler'))
            continue
        literal=fn.strip()
        anchor,level,origin=matched.primary(line-matched.offset,literal)
        if anchor is None:
            failed.append(dict(start,status='snap_failed',reason='no_operation_in_resolved_scope'))
            continue
        point=_binding(matched,anchor['ast_id'])
        signal=sha256(f"{point['snapshot_id']}:{point['compilation_id']}:{rank}".encode()).hexdigest()
        selected.append(dict(point,**start,category=family,rule=ORIGIN,stage_source=ORIGIN,signal_id=signal,
                             evidence_role='review_hypothesis',rationale=why,static_vote=False,
                             op_kind=anchor['op_kind'],snap_level=level,
                             related_evidence=matched.links(anchor,origin,dict.fromkeys(n for n in links if n!=line),literal)))
    return selected,failed
