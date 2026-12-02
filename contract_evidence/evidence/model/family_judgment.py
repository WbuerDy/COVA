"""Ground a candidate-family judgment in source-bound operations and their local scope."""
from bisect import bisect_right
from collections import defaultdict

from contract_evidence.common.schema import source_digest
from contract_evidence.common.taxonomy import SMARTBUGS_LABELS
from contract_evidence.learning.small_model_schema import strip_comments
from contract_evidence.source.alignment_scopes import ScopeIdentityError, verified_ast_context, function_owner_id
from contract_evidence.source.blind_spots.builtins import native_identifier
from contract_evidence.source.blind_spots.context import Context
from contract_evidence.source.evidence_slices import _statement_expression, _terminal
from contract_evidence.source.semantic_dependencies import _children
from contract_evidence.source.source_index import _callee, _node_kind


class _File:
    def __init__(self, path, file, alias, offset, graph):
        self.index = file['index']
        self.path, self.offset, self.alias = path, offset, alias
        self.snapshot = source_digest(file['source'])
        if self.snapshot != file['snapshot_id']:
            raise ValueError('Source snapshot mismatch')
        self.code = strip_comments(file['source'])
        self.lines = self.code.split('\n')
        self.starts = [0] + [i+1 for i,ch in enumerate(self.code) if ch=='\n']
        self.graph = graph
        self.builtins = {}
        self.adjacent = defaultdict(list)
        for edge in graph.get('edges', []):
            self.adjacent[edge['source']].append(edge)
            if edge['source'] != edge['target']:
                self.adjacent[edge['target']].append(edge)
        try:
            self.ast = verified_ast_context(self.index, source=file['source'], snapshot_id=self.snapshot)
        except ScopeIdentityError:
            self.ast = None
        self.ctx = Context(self.index,path,graph) if self.ast else None
        self.decls = {d.get('ast_id'):d for d in self.index.get('declarations', []) if d.get('ast_id') is not None}
        self.by_ast = {n['ast_id']:n for n in graph.get('nodes', {}).values() if n.get('ast_id') is not None}

    def line(self, offset):
        return self.offset + bisect_right(self.starts,offset)

    def info(self):
        compiler = (self.index.get('compiler_ast') or {}).get('provenance',{}).get('compiler',{})
        return dict(file=self.alias,offset=self.offset,snapshot=self.snapshot,
                    compiler=compiler.get('version'),lines={str(i):s for i,s in
                    enumerate(self.lines,self.offset+1) if s.strip()})

    def builtin_check(self, node):
        ident = node.get('id')
        if ident not in self.builtins:
            self.builtins[ident] = (_node_kind(node)=='FunctionCall' and bool(
                native_identifier(self.ctx,_callee(node),{'require','assert'})))
        return self.builtins[ident]

    def checks(self, ident):
        raw,nodes = self.ast['raw'],self.ast['nodes']
        found = {}

        def add(node, role):
            span = nodes.get(node.get('id'))
            if span:
                found[span['start'],role] = dict(role=role,line=self.line(span['start']),
                    code=self.code[span['start']:span['end']])

        child = raw[ident]
        while (parent := raw.get(nodes[child['id']]['parent_id'])) is not None:
            kind = _node_kind(parent)
            parts = _children(parent)
            if kind in ('FunctionDefinition','ModifierDefinition'):
                break
            if self.builtin_check(parent):
                add(parent,'check_evaluates_operation')
            if kind == 'IfStatement' and parts:
                condition = parent.get('condition',parts[0])
                # Compact AST children need not occur in evaluation order.
                if child['id'] != condition['id']:
                    false_body = parent.get('falseBody') if 'nodeType' in parent else (parts[2] if len(parts)>2 else None)
                    arm = 'false' if false_body and child['id']==false_body['id'] else 'true'
                    add(condition,'enclosing_'+arm+'_branch')
            if kind in ('Block','UncheckedBlock'):
                for prior in parts:
                    if prior['id'] == child['id']:
                        break
                    expr = _statement_expression(prior)
                    if self.builtin_check(expr):
                        add(expr,'prefix_check')
                    elif _node_kind(prior)=='IfStatement':
                        children = _children(prior)
                        yes=prior.get('trueBody',children[1] if len(children)>1 else None)
                        no=prior.get('falseBody',children[2] if len(children)>2 else None)
                        if children and _terminal(yes)!=_terminal(no):
                            add(prior.get('condition',children[0]),'continue_if_false' if _terminal(yes) else 'continue_if_true')
            child = parent
        return [v for _,v in sorted(found.items())]

    def site(self, span, bases):
        a,b=span['start'],span['end']
        if span['file']!=self.path or span['snapshot_id']!=self.snapshot or not 0<=a<b<=len(self.code):
            raise ValueError('Candidate site does not match its source')
        ident=span.get('ast_id')
        result=dict(file=self.alias,line=self.line(a),end_line=self.line(b-1),code=self.code[a:b],
                    start=a,end=b,association=sorted(bases),guards=[],links=[],nearby_writes=[],declaration_links=[])
        node=self.ast['nodes'].get(ident) if self.ast else None
        if not node:
            result['scope_status']='source_only'
            return result
        if (node['start'],node['end'])!=(a,b):
            raise ValueError('Candidate operation and compiler range disagree')
        owner=self.decls.get(function_owner_id(node,self.ast['nodes']))
        if not owner:
            result['scope_status']='outside_function'
            return result
        result.update(scope_status='local_syntax',function=[self.line(owner['start']),self.line(owner['end']-1)],
                      node_kind=node['kind'],guards=self.checks(ident))
        gn=self.by_ast.get(ident)
        edges=self.adjacent.get(gn['id'],[]) if gn else []
        links=set()
        for edge in edges:
            left,right=(self.graph['nodes'][edge[k]] for k in ('source','target'))
            if all(n.get('snapshot_id')==self.snapshot and n.get('file')==self.path for n in (left,right)):
                links.add((self.line(left['start']),edge['kind'],self.line(right['start'])))
        result['links']=sorted(links)
        result['nearby_writes']=sorted({self.line(s['start']) for s in self.index.get('anchors',[])
                                       if s['declaration_id']==owner['id'] and s['kind']=='write'})
        declarations={d['id']:d for d in self.decls.values()}
        for rel in self.index.get('declaration_relations',[]):
            if rel.get('source_declaration_id')!=owner['id']:
                continue
            target=declarations.get(rel.get('target_declaration_id'))
            result['declaration_links'].append(dict(kind=rel['kind'],at=self.line(rel['start']),
                target_scope=[self.line(target['start']),self.line(target['end']-1)] if target else None,
                resolution=rel['resolution']))
        return result


def build_judgment_material(aligned, candidates, definitions=None):
    """One shared source table and one decision card per supplied family, irrespective of dataset."""
    files={}
    offset=0
    semantics=aligned.get('semantic_alignment',{})
    for number,(path,file) in enumerate(sorted(aligned['files'].items()),1):
        unit=_File(path,file,'F'+str(number),offset,semantics.get('graphs',{}).get(path,{}))
        files[path]=unit
        offset+=len(unit.lines)
    reports={r['id']:r for r in aligned.get('normalized_evidence',[])}
    if definitions is not None and (not isinstance(definitions, dict) or any(
            not isinstance(k,str) or not isinstance(v,str) or not v.strip() for k,v in definitions.items())):
        raise ValueError('Category definitions must map identifiers to descriptions')
    names={**SMARTBUGS_LABELS,'SWC-110':'Assert violation','SWC-123':'Requirement violation',**(definitions or {})}
    cards={}
    for candidate in candidates:
        family=candidate['family']
        if family in cards:
            raise ValueError('Duplicate candidate family')
        observations=[]
        spans={}

        def bind(s,basis):
            if all(k in s for k in ('file','snapshot_id','start','end')) and s['file'] in files:
                key=(s['file'],s['start'],s['end'],s.get('ast_id'))
                spans.setdefault(key,(s,set()))[1].add(basis)

        for rid in candidate.get('report_ids',[]):
            r=reports[rid]
            unit=files.get(r.get('file'))
            loc=semantics.get('report_locations',{}).get(rid,{})
            for anchor in loc.get('anchors') or [loc]:
                bind(anchor,anchor.get('association_precision','report_location'))
            same_source=unit and r.get('snapshot_id')==unit.snapshot
            observations.append(dict(source=r.get('source'),category=r['category'],rule=r.get('detector'),
                file=unit.alias if unit else None,lines=[unit.offset+i for i in r.get('lines',[])
                    if type(i) is int and 0<i<=len(unit.lines)] if same_source else []))
        if 'operation_shortlist' in candidate:
            from contract_evidence.collection.operation_ranking import top_operations
            selected = top_operations(candidate)
            keys = [dict(file=s['file'], snapshot_id=s['snapshot_id'], ast_id=s['ast_id']) for s in selected]
            if keys != candidate['operation_shortlist']:
                raise ValueError('Candidate operation shortlist differs from its sources')
            selected_ids = {id(s) for s in selected}
        else:
            selected_ids = None
        groups = [(candidate.get('source_sites', []),'source_rule'), (candidate.get('neural_sites', []),'model_proposal')]
        if selected_ids is not None and 'source_snap_operations' in candidate:
            groups=[([p],p.get('stage_source','source_rule')) for p in selected]
            selected_ids=None
        if selected_ids is not None and 'native_sites' in candidate:
            # Selected copies can carry both native provenance and their original review chain.
            groups = [([p], 'native_tool_coordinate' if p.get('evidence_role') == 'native_tool_coordinate'
                       else 'model_proposal' if 'signal_id' in p else 'source_rule') for p in selected]
            selected_ids = None
        for points,source in groups:
            for site in points:
                if selected_ids is not None and id(site) not in selected_ids:
                    continue
                bind(site,source)
                unit=files[site['file']]
                observation=dict(source=source,category=site['category'],rule=site.get('rule'),
                                 file=unit.alias,lines=[unit.line(site['start'])])
                if site.get('evidence_role') == 'review_hypothesis':
                    observation.update(evidence_role='review_hypothesis', rationale=site['rationale'],
                                       related_evidence=[])
                    for detail in site['related_evidence']:
                        if (detail['file'] != site['file'] or detail['snapshot_id'] != unit.snapshot
                                or not unit.ast or detail['compilation_id'] != unit.ast['compilation_id']
                                or detail['ast_id'] not in unit.ast['nodes']):
                            raise ValueError('Related review evidence does not match the compiled source')
                        bind(detail, detail['role'])
                        observation['related_evidence'].append(dict(role=detail['role'], file=unit.alias,
                                                                   line=unit.line(detail['start'])))
                observations.append(observation)
        sites=[files[s['file']].site(s,bases) for _,(s,bases) in sorted(spans.items(),
               key=lambda kv:(kv[0][:3],str(kv[0][3])))]
        cards[family]=dict(family=family,definition=names.get(family,family.replace('_',' ')),
                           subtypes={k:names.get(k,k) for k in sorted(set(candidate['categories']))},
                           observations=observations,sites=sites)
    return dict(sources=[f.info() for f in files.values()],cards=cards)
