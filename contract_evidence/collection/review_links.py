"""Attach resolved caller and modifier receipts to existing compiler-bound review operations."""
from collections import defaultdict
from hashlib import sha256

from contract_evidence.collection.entry_review import _condition
from contract_evidence.collection.review_evidence import _ReviewRelations
from contract_evidence.source.alignment_scopes import function_owner_id


class ReviewCallLinks:
    """A one-hop index for one verified Solidity source. The caller supplies same-family core IDs."""

    def __init__(self, index, ctx, path):
        source=index['source']
        if (sha256(source.encode()).hexdigest()!=ctx['snapshot_id']
                or index['snapshot_id']!=ctx['snapshot_id']
                or (index.get('compiler_ast') or {}).get('ast')!=ctx['root']):
            raise ValueError('Source or compiler AST differs from review context')
        self.view=_ReviewRelations(index,ctx,path,{})
        self.entries={}
        self.callers=defaultdict(list)
        self.targets={}
        self.raw=ctx['raw']
        if (ctx['root'] or {}).get('nodeType')=='SourceUnit':
            for entry,fn,call in self.view.paths():
                self.entries[entry['id']]=entry
                if call:
                    self.callers[fn['id']].append((entry,call))
                    self.targets[call['id']]=fn['id']

    def point(self, raw):
        return self.view.point(raw)

    def modifier_guards(self, fn):
        for invocation in fn.get('modifiers',[]):
            ref=invocation.get('modifierName',{}).get('referencedDeclaration')
            mod=self.raw.get(ref,{})
            if mod.get('nodeType')!='ModifierDefinition' or mod.get('virtual'):
                continue
            body=(mod.get('body') or {}).get('statements',[])
            placeholders=[j for j,s in enumerate(body) if s.get('nodeType')=='PlaceholderStatement']
            if len(placeholders)!=1:
                continue
            for stmt in body[:placeholders[0]]:
                condition=_condition(stmt)
                if condition:
                    yield stmt.get('expression') or condition
                elif stmt.get('nodeType') not in {'VariableDeclarationStatement','EmitStatement'}:
                    break

    def extend(self, primary, family_core_ids):
        """Preserve every primary and existing link. Fill spare associated slots up to four."""
        aid=primary['ast_id']
        op=self.raw.get(aid)
        bound=self.point(op)
        fields=('file','snapshot_id','compilation_id','start','end','line','quote','function_ast_id')
        if not bound or any(primary.get(k)!=bound[k] for k in fields):
            raise ValueError('Primary does not resolve in the current compiler AST')
        links=list(primary.get('related',()))
        seen={aid,*(p['ast_id'] for p in links)}
        def add(role, node):
            point=self.point(node)
            if point and point['concrete'] and point['ast_id'] not in seen and len(links)<4:
                links.append(dict(point,role=role))
                seen.add(point['ast_id'])
        if not bound['concrete'] or len(links)>=4:
            return dict(primary,related=links)
        owner=bound['function_ast_id']
        entry=self.entries.get(owner)
        if aid in self.targets:
            target=self.targets[aid]
            # A caller can only cite a callee operation independently nominated for this family.
            matches=[self.raw[n] for n in family_core_ids if n in self.view.nodes and
                     function_owner_id(self.view.nodes[n],self.view.nodes)==target and self.point(self.raw[n])['concrete']]
            matches.sort(key=lambda n:(self.view.nodes[n['id']]['start'],self.view.nodes[n['id']]['end']))
            if len(matches)==1:
                add('one_hop_family_core',matches[0])
        paths=self.callers.get(owner,[])
        if primary.get('entry_ast_id') is not None:
            paths=[p for p in paths if p[0]['id']==primary['entry_ast_id']]
        if len(paths)==1:
            entry,call=paths[0]
            add('one_hop_entry_call',call)
        if entry:
            for guard in self.modifier_guards(entry):
                add('one_hop_modifier_guard',guard)
        if len(paths)==1:
            for guard in self.modifier_guards(self.raw[owner]):
                add('one_hop_helper_modifier_guard',guard)
        return dict(primary,related=links)
