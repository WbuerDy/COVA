#!/usr/bin/env python3
"""Local Slither adapter: conditional failure continuation, never a SWC label.

Uses the installed Slither CFG, IR and dependency API (AGPL-3.0); no upstream
implementation is vendored. See docs/reference-static-confirmation.md.
Only the JSON artifact, not this process or its source, crosses into the host.
"""
import hashlib
import importlib.metadata
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from slither import Slither
from slither.analyses.data_dependency.data_dependency import is_dependent
from slither.core.cfg.node import NodeType
from slither.core.variables.local_variable import LocalVariable
from slither.slithir.operations import (Assignment, Binary, Condition, InternalCall, LowLevelCall,
                                       Return, Send, SolidityCall, Unary, Unpack)
from slither.slithir.variables import Constant, TemporaryVariable, TupleVariable


def span(mapping):
    return dict(start=mapping.start, length=mapping.length)


def value(variable, environment):
    if isinstance(variable, Constant):
        raw=variable.value
        return raw if type(raw) in (bool,int) else None
    return environment.get(variable)


def local(variable):
    return (isinstance(variable, TemporaryVariable) or
            isinstance(variable, LocalVariable) and variable.location != 'storage')


def binary(ir, env):
    left,right=value(ir.variable_left,env),value(ir.variable_right,env)
    op=ir.type.value
    if op=='&&':
        if left is False or right is False:return False
        return True if left is True and right is True else None
    if op=='||':
        if left is True or right is True:return True
        return False if left is False and right is False else None
    if left is None or right is None or type(left) is not type(right):return None
    if op=='==':return left==right
    if op=='!=':return left!=right
    return None


def helper_scope(ir, root):
    """Only a concrete same-contract boolean helper, without dynamic dispatch."""
    target=ir.function
    if (target is None or ir.is_modifier_call or target.visibility not in ('internal','private')
            or not target.is_implemented or target.entry_point is None or target.modifiers
            or target.contract != root.contract or root.contract.inheritance or root.contract.derived_contracts
            or target.is_virtual or len(ir.arguments)!=len(target.parameters)
            or len(target.returns)>1
            or any(str(v.type)!='bool' or not local(v) for v in [*target.parameters,*target.returns])
            or any(n.type==NodeType.ASSEMBLY for n in target.nodes)):
        return None
    return target


def verify(call, limit):
    function=call.node.function
    result=dict(**span(call.expression.source_mapping),status='unknown',
                reason='unsupported_function_scope',abort_nodes=[],dependency_checks=[],
                helper_calls=[],predicate_observations=[])
    if (function.visibility not in ('public','external') or function.modifiers
            or function.is_constructor or any(n.type==NodeType.ASSEMBLY for n in function.nodes)):
        return result
    initial={call.lvalue: (False,None) if isinstance(call.lvalue,TupleVariable) else False}
    # Work item: CFG node, next IR, frame-local values, visited nodes, call frames.
    # Returning from a helper resumes after the call in the SAME caller node.
    stack=[(call.node,call.node.irs.index(call)+1,initial,frozenset(),())]
    aborted=[];checks=[];helpers=[];predicates={};nonabort=False;unknown=False;steps=0;reason='modeled_continuations'

    def resume(values, env, frames):
        if not frames:return False
        node,index,caller_env,visited,lvalue=frames[-1]
        restored=dict(caller_env)
        if lvalue is not None:
            restored[lvalue]=value(values[0],env) if len(values)==1 else None
        stack.append((node,index,restored,visited,frames[:-1]))
        return True

    while stack:
        node,start,env,visited,frames=stack.pop();steps+=1
        if steps>limit:
            unknown=True;reason='analysis_budget';break
        # A resumed call is not a back edge. All actual CFG edges enter at IR0.
        if (start==0 and node in visited) or node.type in (NodeType.IFLOOP,NodeType.STARTLOOP,NodeType.ENDLOOP):
            unknown=True;reason='loop_continuation';continue
        visited=visited|{node};condition=None;has_condition=False;stop=False
        if node.type==NodeType.THROW:
            aborted.append(dict(node_id=node.node_id,**span(node.source_mapping)));continue
        for index in range(start,len(node.irs)):
            ir=node.irs[index]
            if isinstance(ir,Assignment) and local(ir.lvalue):
                env[ir.lvalue]=value(ir.rvalue,env)
            elif isinstance(ir,Unpack) and local(ir.lvalue):
                values=value(ir.tuple,env)
                env[ir.lvalue]=values[ir.index] if isinstance(values,tuple) and ir.index<len(values) else None
            elif isinstance(ir,Unary) and ir.type.value=='!' and local(ir.lvalue):
                v=value(ir.rvalue,env);env[ir.lvalue]=not v if type(v) is bool else None
            elif isinstance(ir,Binary) and ir.type.value in ('&&','||','==','!=') and local(ir.lvalue):
                env[ir.lvalue]=binary(ir,env)
            elif type(ir) is InternalCall:
                target=helper_scope(ir,function)
                active={node.function,*(frame[0].function for frame in frames)}
                if target is None or target in active or len(frames)>=8:
                    unknown=True;reason='unsupported_helper_scope';stop=True;break
                # Slither already orders named arguments into formal order.
                arguments=[value(arg,env) for arg in ir.arguments]
                if any(v is not None and type(v) is not bool for v in arguments):
                    unknown=True;reason='unsupported_helper_value';stop=True;break
                local_env=dict(zip(target.parameters,arguments))
                # Solidity boolean return variables default to false, including
                # named-return fallthrough and unassigned bare returns.
                local_env.update({v:False for v in target.returns})
                helpers.append(dict(**span(ir.expression.source_mapping),target=span(target.source_mapping),
                                    argument_values=arguments,depth=len(frames)+1))
                frame=(node,index+1,dict(env),visited,ir.lvalue)
                stack.append((target.entry_point,0,local_env,frozenset(),(*frames,frame)))
                stop=True;break
            elif isinstance(ir,Condition):
                condition=value(ir.value,env);has_condition=True
                checks.append(dict(node_id=node.node_id,depends_on_result=is_dependent(ir.value,call.lvalue,node.function)))
            elif isinstance(ir,SolidityCall) and ir.function.full_name in ('require(bool)','require(bool,string)','assert(bool)','revert()','revert(string)'):
                reverting=ir.function.full_name.startswith('revert(')
                if not reverting:
                    arg=ir.arguments[0];observed=value(arg,env)
                    checks.append(dict(node_id=node.node_id,depends_on_result=is_dependent(arg,call.lvalue,node.function)))
                    location=span(ir.expression.source_mapping);kind=ir.function.full_name.split('(',1)[0]
                    key=(location['start'],location['length'],kind)
                    row=predicates.setdefault(key,dict(**location,guard_kind=kind,values=[]))
                    normalized=observed if type(observed) is bool else None
                    if normalized not in row['values']:row['values'].append(normalized)
                    reverting=observed is False
                # Unknown require may abort or continue. Exploring continuation
                # overapproximates all non-aborting executions.
                if reverting:
                    aborted.append(dict(node_id=node.node_id,**span(node.source_mapping)));stop=True;break
            elif isinstance(ir,Return):
                if not resume(ir.values or node.function.returns,env,frames):nonabort=True
                stop=True;break
            else:
                unknown=True;reason='unsupported_ir';stop=True;break
        if stop:continue
        if not node.sons:
            if not resume(node.function.returns,env,frames):nonabort=True
            continue
        if has_condition:
            if node.type!=NodeType.IF or node.son_true is None or node.son_false is None:
                unknown=True;reason='unsupported_branch';continue
            targets=([node.son_true] if condition is True else [node.son_false] if condition is False
                     else [node.son_true,node.son_false])
        elif len(node.sons)==1:
            targets=node.sons
        else:
            unknown=True;reason='unsupported_branch';continue
        stack.extend((son,0,dict(env),visited,frames) for son in targets)
    result.update(status='unknown' if unknown else 'not_proven' if nonabort or not aborted else 'all_failure_paths_revert',
                  reason=reason,abort_nodes=aborted,dependency_checks=checks,steps=steps,
                  helper_calls=helpers,predicate_observations=list(predicates.values()))
    return result


def main():
    request=json.load(sys.stdin);source=request['source'];solc=Path(request['solc']).resolve()
    artifact=dict(schema='elsa-slither-failure-v1',source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                  backend='slither',backend_version=importlib.metadata.version('slither-analyzer'),
                  compiler_sha256=hashlib.sha256(solc.read_bytes()).hexdigest(),calls=[],status='failed')
    artifact['compiler_version']=subprocess.run([str(solc),'--version'],check=True,capture_output=True,text=True).stdout.strip()
    try:
        with tempfile.TemporaryDirectory(prefix='elsa-native-check-') as directory:
            path=Path(directory)/'input.sol';path.write_text(source)
            slither=Slither(str(path),solc=str(solc))
            # Imports require binding every dependency snapshot before reuse.
            if len(slither.source_code)!=1:
                artifact['reason']='multiple_source_files';return artifact
            calls={}
            for contract in slither.contracts:
                for function in contract.functions_declared:
                    for node in function.nodes:
                        for ir in node.irs:
                            if isinstance(ir,(LowLevelCall,Send)):
                                finding=verify(ir,request['max_steps'])
                                key=(finding['start'],finding['length'])
                                # Repeated compiler contexts must agree; do not
                                # silently select a more favorable inherited view.
                                if key in calls and calls[key]!=finding:
                                    finding.update(status='unknown',reason='ambiguous_compiler_context')
                                calls[key]=finding
            artifact.update(status='ok',calls=[calls[k] for k in sorted(calls)])
    except Exception as error:
        artifact.update(status='failed',calls=[],reason='compilation_or_analysis_failure',error_type=type(error).__name__)
    return artifact


if __name__=='__main__':
    print(json.dumps(main(),separators=(',',':')))
