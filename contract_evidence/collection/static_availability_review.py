"""Review availability relationships witnessed at an ABI entry and one resolved helper."""
from .entry_review import _condition
from .review_evidence import _ReviewRelations


_LOOPS = {'ForStatement', 'WhileStatement', 'DoWhileStatement'}


def _enclosing(view,node,owner):
    parent=view.nodes[node['id']].get('parent_id')
    while parent in view.nodes and parent!=owner:
        yield view.raw[parent]
        parent=view.nodes[parent].get('parent_id')


def one_hop_availability_chains(index,ctx,path):
    """Only cite relationships with a uniquely resolved caller, callee and effect."""
    if (ctx['root'] or {}).get('nodeType')!='SourceUnit':
        return
    view=_ReviewRelations(index,ctx,path,{})
    paths=view.paths()
    view.prepare(paths)
    for entry,helper,call in paths:
        if call is None:
            continue
        scope=(entry,helper,call)
        parents=list(_enclosing(view,call,entry['id']))
        loop=next((n for n in parents if n.get('nodeType') in _LOOPS and n.get('body')
                   and view.inside(call,n['body'])),None)
        if loop:
            for node in view.tree(helper['body']):
                if view.external(node) and view.point(node):
                    if any(n.get('nodeType')=='TryStatement' for n in _enclosing(view,node,helper['id'])):
                        continue
                    condition=loop.get('condition') or loop
                    yield from view.emit(scope,'denial_of_service','loop_with_resolved_helper_dependency',node,
                        [('abi_loop_bound',condition)],.69,
                        'The loop body invokes a resolved internal helper containing an external dependency.',
                        'one_hop_loop_dependency')
        check=next((n.get('expression',{}) for n in parents if n.get('nodeType')=='ExpressionStatement'
                    and _condition(n)==call),None)
        if not check:
            continue
        statements=helper['body'].get('statements',[])
        if len(statements)!=1 or statements[0].get('nodeType')!='Return':
            continue
        returned=statements[0].get('expression')
        if not returned or not view.external(returned):
            continue
        if returned.get('typeDescriptions',{}).get('typeString')!='bool':
            continue
        yield from view.emit(scope,'denial_of_service','entry_requires_resolved_helper_result',returned,
            [('abi_requires_helper_result',check)],.74,
            'The ABI entry requires the boolean returned directly from a resolved external operation.',
            'entry_depends_on_external_result')
