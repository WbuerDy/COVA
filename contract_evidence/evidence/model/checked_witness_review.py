"""Identify an admitted arithmetic citation that actually describes a proven guard."""
from bisect import bisect_right
import re

from contract_evidence.collection.candidates import _source_files
from contract_evidence.compiler.compiler_ast import validate_artifact
from contract_evidence.source.source_index import _ast_walk


_PREVENT = re.compile(r'\bprevent(?:s|ed|ing)?\b[^.!?;]{0,90}\b(?:under|over)flow\w*', re.I)
_CONFLICT = re.compile(r"\b(?:but|yet|however|although|unless|except|fails?|failure|bypass\w*|vulnerab\w*|"
                       r"cannot|could|can|may|might|potential\w*|without|still|instead|corrupt\w*)\b|n['’]t\b|\b(?:not|never)\s+\w*\s*prevent", re.I)


def suggest(report):
    finding = report.get('findings',{}).get('arithmetic',{})
    w = finding.get('independent_witness') or {}
    assessment = finding.get('targeted_assessment') or {}
    if (finding.get('basis') != 'corroborated_causal_witness' or 'arithmetic' not in report.get('retained',[])
            or finding.get('admissible_witnesses') != [dict(origin='differential',witness=w)]
            or finding.get('native_cluster_status') != 'PENDING'
            or assessment.get('status') != 'INSUFFICIENT' or assessment.get('witness') is not None):
        return False
    op = w.get('operation') or {}
    if (op != w.get('consequence') or not re.match(r'^\s*function\s+\w+\s*\(',op.get('quote',''))
            or not finding.get('citations')):
        return False
    return all(isinstance(v,str) and _PREVENT.search(v) and not _CONFLICT.search(v)
               for v in (w.get('cause'),w.get('effect')))


def _operand(node):
    return node.get('referencedDeclaration') if node.get('nodeType') == 'Identifier' else None


def _checked(fn,version):
    if (fn.get('kind') != 'function' or fn.get('visibility') not in ('internal','private')
            or fn.get('stateMutability') != 'pure' or fn.get('virtual') or fn.get('modifiers')):
        return None
    body = (fn.get('body') or {}).get('statements',[])
    unchecked = len(body)==1 and body[0]['nodeType']=='UncheckedBlock'
    if unchecked:
        body = body[0]['statements']
    if len(body) not in (1,2) or body[-1]['nodeType'] != 'Return':
        return None
    expr = body[-1].get('expression') or {}
    typename = expr.get('typeDescriptions',{}).get('typeString','')
    if (expr.get('nodeType')!='BinaryOperation' or expr.get('operator') not in ('+','-') or expr.get('function')
            or not re.fullmatch(r'uint\d+',typename)):
        return None
    params = {p['id'] for p in fn['parameters']['parameters'] if p.get('typeDescriptions',{}).get('typeString')==typename}
    sides = tuple(_operand(expr[k]) for k in ('leftExpression','rightExpression'))
    if not set(sides)<=params:
        return None
    if len(body)==1:
        return 'compiler_checked_unsigned_arithmetic' if version >= (0,8,0) and not unchecked else None
    call=body[0].get('expression') or {}
    builtin=call.get('expression') or {}
    if (body[0]['nodeType']!='ExpressionStatement' or call.get('nodeType')!='FunctionCall' or
            builtin.get('name') not in ('require','assert') or builtin.get('referencedDeclaration',0)>=0
            or not call.get('arguments') or expr['operator']!='-'
            or any(a.get('nodeType') not in ('Identifier','Literal') for a in call['arguments'][1:])):
        return None
    guard=call['arguments'][0]
    if guard.get('nodeType')!='BinaryOperation' or guard.get('function'):
        return None
    guarded=tuple(_operand(guard[k]) for k in ('leftExpression','rightExpression'))
    if (guard['operator'] in ('>=','>') and guarded==sides or guard['operator'] in ('<=','<') and guarded==sides[::-1]):
        return 'dominating_unsigned_subtraction_bound'
    return None


def _range(node,starts,size_in_bytes,file_id):
    parts = node.get('src','').split(':')
    if len(parts)!=3 or not all(p.isdecimal() for p in parts):
        return None
    start,size,idx=map(int,parts)
    if idx!=file_id or not size or start+size>size_in_bytes:
        return None
    return bisect_right(starts,start),bisect_right(starts,start+size-1)


def _covered_call(nodes,n,fn_id):
    statements={'Return','ExpressionStatement','VariableDeclarationStatement'}
    spans=[span for node,span in nodes if span and span[0]<=n<=span[1] and node.get('nodeType') in statements]
    if spans!=[(n,n)]:
        return False
    local = [node for node,span in nodes if span == (n,n)]
    calls = [node for node in local if node.get('nodeType')=='FunctionCall']
    if len(calls)!=1 or calls[0].get('expression',{}).get('referencedDeclaration')!=fn_id:
        return False
    return not any(node.get('nodeType') in ('BinaryOperation','UnaryOperation','Conditional') or
                   node.get('nodeType')=='Assignment' and node.get('operator')!='=' for node in local)


def refute(raw,material,report):
    if not suggest(report) or raw.get('id')!=report.get('id') or len(material.get('sources',[]))!=1:
        return {}
    unit=material['sources'][0]
    try:
        primary,files=_source_files(raw)
    except ValueError:
        return {}
    snapshot=files[primary]['snapshot_id']
    if (len(files)!=1 or unit['snapshot']!=snapshot or report['snapshots']!=[snapshot]
            or unit.get('offset')!=0):
        return {}
    verified=validate_artifact(raw.get('compiler_ast'),files,primary)
    if verified['status']!='matched' or verified['compiler']['status']!='known':
        return {}
    wrapped=verified['files'][primary]
    tree=wrapped.get('ast',{})
    if tree.get('nodeType')!='SourceUnit':
        return {}
    source=files[primary]['source']
    data=source.encode()
    lines=source.split('\n')
    file_id=int(tree['src'].split(':')[-1])
    starts=[0]+[m.end() for m in re.finditer(b'\n',data)]
    nodes=[(node,_range(node,starts,len(data),file_id)) for node,_ in _ast_walk(tree)]
    finding=report['findings']['arithmetic']
    op=finding['independent_witness']['operation']
    n=op.get('line')
    if (type(n) is not int or not 1<=n<=len(lines) or op.get('file')!=unit['file']
            or op['quote']!=lines[n-1] or unit['lines'].get(str(n))!=lines[n-1]):
        return {}
    matches=[fn for fn,span in nodes if span and span[0]==n and span[1]>n and fn.get('nodeType')=='FunctionDefinition']
    if len(matches)!=1:
        return {}
    fn=matches[0]
    proof=_checked(fn,tuple(verified['compiler']['version']))
    if not proof:
        return {}
    covered=[]
    for c in finding['citations']:
        line=c.get('line')
        if (c.get('file')!=unit['file'] or c.get('snapshot')!=snapshot or type(line) is not int
                or not 1<=line<=len(lines) or c.get('quote')!=lines[line-1] or unit['lines'].get(str(line))!=lines[line-1]
                or not _covered_call(nodes,line,fn['id'])):
            return {}
        covered.append(line)
    return dict(arithmetic=dict(basis=proof,snapshot=snapshot,file=unit['file'],function_ast_id=fn['id'],
                                declaration_line=n,confirmed_call_lines=sorted(set(covered))))
