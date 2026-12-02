"""Small compiler-only storage identity analysis; no lexical alias guesses."""
from contract_evidence.source.source_index import _ast_walk, _attrs, _node_kind
import re


def _child(node,modern,index=0):
    return node.get(modern) or (node.get('children',[])+[{}]*(index+1))[index]


def _start(node):
    try:return int(node['src'].split(':')[0])
    except (KeyError,ValueError,AttributeError):return -1


def storage_aliases(definition,nodes):
    """Only unconditional local storage bindings to stable, compiler-bound paths.

    Do not resolve memory copies, branch-local declarations, mutable symbolic
    indices, alias reassignments, or absent declarations. Keys are msg.sender or
    literals; these cannot change between the binding and later uses.
    """
    body=definition.get('body')
    if body is None:
        body=next((n for n in definition.get('children',[]) if _node_kind(n)=='Block'),{})
    statements=body.get('statements',body.get('children',[])) if isinstance(body,dict) else []
    changed=set()
    uses={}
    def rebound(node):
        if _node_kind(node)=='Identifier':return {_attrs(node).get('referencedDeclaration')}
        if _node_kind(node)=='TupleExpression':
            return set().union(*(rebound(n) for n in node.get('components',node.get('children',[])) if isinstance(n,dict)))
        return set()
    for node,_ in _ast_walk(definition):
        kind=_node_kind(node)
        if kind=='Identifier':
            attrs=_attrs(node);types=attrs.get('typeDescriptions',{})
            pointer=('_storage_ptr' in types.get('typeIdentifier','')
                     or 'storage pointer' in attrs.get('type',types.get('typeString','')))
            uses.setdefault(attrs.get('referencedDeclaration'),[]).append(pointer)
        if kind=='Assignment':lhs=_child(node,'leftHandSide')
        elif kind=='UnaryOperation' and _attrs(node).get('operator') in ('delete','++','--'):
            lhs=_child(node,'subExpression')
        else:continue
        changed.update(rebound(lhs))
    result={}

    def stable_key(node):
        if _node_kind(node)=='Literal':
            # String/byte literal contents are intentionally absent from the
            # public packet. Do not collapse distinct hidden keys into one slot.
            attrs=_attrs(node);value=attrs.get('value')
            return (attrs.get('kind',attrs.get('token'))=='number' and isinstance(value,str)
                    and bool(re.fullmatch(r'(?:0[xX][0-9a-fA-F]+|[0-9]+)',value)))
        if _node_kind(node)!='MemberAccess':return False
        base=_child(node,'expression');a=_attrs(base)
        return (_attrs(node).get('memberName',_attrs(node).get('member_name'))=='sender'
            and _node_kind(base)=='Identifier' and a.get('name',a.get('value'))=='msg'
            and _node_kind(nodes.get(a.get('referencedDeclaration'),{}))!='VariableDeclaration')

    def path(node):
        kind=_node_kind(node);attrs=_attrs(node)
        if kind=='Identifier':
            ref=attrs.get('referencedDeclaration')
            return _attrs(nodes.get(ref,{})).get('stateVariable') is True or ref in result
        if kind=='IndexAccess':return path(_child(node,'baseExpression')) and stable_key(_child(node,'indexExpression',1))
        if kind=='MemberAccess':
            return (_node_kind(nodes.get(attrs.get('referencedDeclaration'),{}))=='VariableDeclaration'
                    and path(_child(node,'expression')))
        return False

    for statement in statements:
        if _node_kind(statement)!='VariableDeclarationStatement':continue
        children=statement.get('children',[])
        declarations=statement.get('declarations',[n for n in children if _node_kind(n)=='VariableDeclaration'])
        rhs=statement.get('initialValue',children[-1] if children else {})
        if len(declarations)!=1 or not isinstance(declarations[0],dict):continue
        declaration=declarations[0];attrs=_attrs(declaration);ref=declaration.get('id')
        location=attrs.get('storageLocation');typ=attrs.get('typeDescriptions',{})
        storage=(location=='storage' or (location!='memory' and (
            '_storage_ptr' in typ.get('typeIdentifier','') or 'storage' in attrs.get('type','')
            or bool(uses.get(ref)) and all(uses[ref]))))
        if not storage or ref in changed or not isinstance(rhs,dict) or not path(rhs):continue
        try:end=_start(statement)+int(statement['src'].split(':')[1])
        except (KeyError,ValueError,AttributeError):continue
        result[ref]=(rhs,end)
    return result


def state_roots(expr):
    if not isinstance(expr,dict):return set()
    if expr.get('kind')=='symbol':return {expr['id']} if expr.get('role')=='state' else set()
    if expr.get('kind') in ('index','member'):return state_roots(expr.get('base'))
    if expr.get('kind')=='tuple':return set().union(*(state_roots(x) for x in expr.get('operands',[])))
    return set()


def link_writes(facts):
    """Add only compiler-proven writes to existing possible state dependencies."""
    relations={f['state_id']:f for f in facts if f.get('kind')=='state_relation'}
    for op in facts:
        if op.get('operation')!='state_write' or op.get('indexing_mode')!='ast':continue
        expr=op.get('expression',{})
        lhs=(expr.get('operands') or [{}])[0] if expr.get('kind')=='assignment' else expr.get('operand')
        for state in state_roots(lhs):
            if state not in relations:continue
            writers=relations[state]['writers']
            entry=next((w for w in writers if w['function_id']==op['function_id']),None)
            if entry is None:
                entry=dict(function_id=op['function_id'],orders=[],accesses=[]);writers.append(entry)
            if op['order'] in entry['orders']:continue
            entry['orders']=sorted(entry['orders']+[op['order']])
            entry['accesses'].append(dict(order=op['order'],binding_basis='compiler_ast',
                access_basis='compiler_storage_path',control_path=op['control_path']))
