#!/usr/bin/env python3
"""Restricted mutex and Ether-accounting certificates, never detector silence."""
import hashlib
import importlib.metadata
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import z3
from slither import Slither
from slither.core.cfg.node import NodeType
from slither.core.declarations import Contract
from slither.core.declarations.solidity_variables import SolidityVariable
from slither.core.expressions import AssignmentOperation
from slither.core.solidity_types import MappingType, UserDefinedType
from slither.core.variables.local_variable import LocalVariable
from slither.core.variables.state_variable import StateVariable
from slither.slithir.operations import (Assignment, Binary, Condition, HighLevelCall, Index,
    InternalCall, LowLevelCall, Return, Send, SolidityCall, Transfer, Unary)
from slither.slithir.variables import Constant, ReferenceVariable, TemporaryVariable
from slither_arithmetic_worker import read_only_expression, unsigned_bits, span


class Unknown(Exception):pass
class NotProven(Exception):pass


def irs(function):return [ir for n in function.nodes for ir in n.irs]
def external(ir):return type(ir) in (LowLevelCall, HighLevelCall, Send, Transfer)
def payout(ir):return external(ir) and getattr(ir,'call_value',None) is not None


def safe_scope(contract):
    if contract.inheritance or contract.derived_contracts:raise Unknown('inheritance')
    for f in contract.functions_and_modifiers_declared:
        if f.is_virtual:raise Unknown('virtual_dispatch')
        if any(getattr(v,'location',None)=='storage' for v in f.variables):
            raise Unknown('storage_alias')
        for state in f.state_variables_written:
            typ=state.type
            if isinstance(typ,MappingType):
                if not (unsigned_bits(typ.type_from) or str(typ.type_from) in ('address','bool')):
                    raise Unknown('unmodeled_storage_key')
                typ=typ.type_to
            if not (unsigned_bits(typ) or str(typ) in ('address','bool')
                    or isinstance(typ,UserDefinedType) and isinstance(typ.type,Contract)):
                raise Unknown('unmodeled_storage_write')
        for n in f.nodes:
            if n.type==NodeType.ASSEMBLY:raise Unknown('assembly')
            for ir in n.irs:
                if type(ir) is LowLevelCall and ir.function_name!='call':raise Unknown('foreign_storage_call')
                if type(ir) is SolidityCall and ir.function.full_name.startswith(('selfdestruct','suicide')):
                    raise Unknown('destructive_call')
                if type(ir).__name__ in ('InternalDynamicCall','LibraryCall','NewContract'):
                    raise Unknown('unmodeled_dispatch')


def modifier_lock(modifier):
    """Match actual resolved IR, with no user-supplied name convention."""
    if modifier.parameters or modifier.modifiers:raise Unknown('modifier_parameters')
    sequence=[];node=modifier.entry_point;seen=set()
    while node is not None:
        if node in seen or len(node.sons)>1:raise Unknown('modifier_control_flow')
        seen.add(node)
        if node.type==NodeType.PLACEHOLDER:sequence.append(None)
        sequence.extend(node.irs)
        node=node.sons[0] if node.sons else None
    if len(seen)!=len(modifier.nodes) or len(sequence)!=5:raise Unknown('modifier_shape')
    neg,guard,on,placeholder,off=sequence
    if (type(neg) is not Unary or neg.type.value!='!' or not isinstance(neg.rvalue,StateVariable)
            or str(neg.rvalue.type)!='bool' or type(guard) is not SolidityCall
            or guard.function.full_name not in ('require(bool)','assert(bool)')
            or guard.arguments!=[neg.lvalue] or placeholder is not None
            or type(on) is not Assignment or on.lvalue!=neg.rvalue
            or type(off) is not Assignment or off.lvalue!=neg.rvalue
            or not isinstance(on.rvalue,Constant) or on.rvalue.value is not True
            or not isinstance(off.rvalue,Constant) or off.rvalue.value is not False):
        raise Unknown('modifier_not_mutex')
    return neg.rvalue


def mutex(contract, call, limit):
    f=call.node.function
    if any(v.visibility=='public' for v in contract.state_variables):raise Unknown('unguarded_state_getter')
    if f.visibility not in ('public','external') or len(f.modifiers)!=1:raise Unknown('no_resolved_mutex')
    lock=modifier_lock(f.modifiers[0]);entries=[];steps=0
    for entry in contract.functions_declared:
        if entry.is_constructor:continue
        body=irs(entry);steps+=len(body)+len(entry.nodes)
        if steps>limit:raise Unknown('analysis_budget')
        if lock in entry.state_variables_written:raise Unknown('body_writes_mutex')
        if any(type(ir) is InternalCall and not ir.is_modifier_call for ir in body):
            raise Unknown('internal_mutex_dispatch')
        # An otherwise empty function can reset storage in its modifier.
        relevant=(entry.modifiers or entry.state_variables_written or entry.state_variables_read
                  or any(external(ir) for ir in body))
        if relevant and entry.visibility in ('public','external'):
            if len(entry.modifiers)!=1 or modifier_lock(entry.modifiers[0])!=lock:
                raise Unknown('unprotected_entry')
            entries.append(span(entry))
    if not entries:raise Unknown('empty_entry_inventory')
    return dict(mode='mutex',checks=steps,entry_points=entries,state=span(lock))


class Accounting:
    def __init__(self, account, limit, timeout):
        self.account=account;self.bits=unsigned_bits(account.type.type_to)
        self.limit=limit;self.timeout=timeout;self.checks=0

    def query(self,path,condition=None):
        if self.timeout<=0:raise Unknown('solver_budget')
        solver=z3.Solver();solver.set(timeout=self.timeout);solver.add(*path)
        if condition is not None:solver.add(condition)
        result=solver.check();self.checks+=1
        if result==z3.unknown:raise Unknown('solver_unknown')
        return result

    def prove(self,path,condition):
        if self.query(path,z3.Not(condition))!=z3.unsat:raise NotProven('accounting_counterexample')

    def fresh(self,typ,path):
        if str(typ)=='bool':return z3.FreshBool('bool')
        bits=unsigned_bits(typ) or (160 if str(typ)=='address' else None)
        if not bits:raise Unknown('unsupported_type')
        value=z3.FreshInt('value');path.extend((value>=0,value<2**bits));return value

    def read(self,var,env,refs,path):
        if isinstance(var,Constant):
            if type(var.value) is bool:return z3.BoolVal(var.value)
            if type(var.value) is int and var.value>=0:return z3.IntVal(var.value)
            raise Unknown('constant')
        if isinstance(var,ReferenceVariable):
            if refs.get(var)!=self.account:raise Unknown('reference')
            return env[self.account]
        if isinstance(var,SolidityVariable) and str(var) in ('msg.sender','msg.value'):
            return env[str(var)]
        if var not in env:
            if not isinstance(var,(StateVariable,SolidityVariable)):raise Unknown('unbound_value')
            env[var]=self.fresh(var.type,path)
        return env[var]

    def write(self,var,value,env,refs,callback):
        if isinstance(var,ReferenceVariable):
            if refs.get(var)!=self.account:raise Unknown('reference_write')
            if callback:raise NotProven('credit_write_after_callback')
            env[self.account]=value
        elif isinstance(var,(TemporaryVariable,LocalVariable)):
            if isinstance(var,LocalVariable) and var.location=='storage':raise Unknown('storage_alias')
            env[var]=value
        else:raise Unknown('other_state_write')

    def function(self,f):
        if (f.modifiers or not f.is_implemented or f.entry_point is None
                or any(n.type in (NodeType.IFLOOP,NodeType.STARTLOOP,NodeType.ENDLOOP) for n in f.nodes)):
            raise Unknown('function_scope')
        for ir in irs(f):
            if isinstance(ir,Binary):
                exp=ir.expression
                valid=(read_only_expression(exp.expression_left) and read_only_expression(exp.expression_right)
                       if type(exp) is AssignmentOperation else read_only_expression(exp))
                if not valid:raise Unknown('effectful_expression')
        path=[];initial=self.fresh(self.account.type.type_to,path)
        env={self.account:initial,'msg.sender':self.fresh('address',path),'msg.value':self.fresh('uint256',path)}
        env.update({p:self.fresh(p.type,path) for p in f.parameters})
        incoming=env['msg.value'];reached=set();steps=0
        stack=[(f.entry_point,env,{},path,z3.IntVal(0),False,frozenset())]
        while stack:
            node,env,refs,path,sent,callback,visited=stack.pop();steps+=1
            if steps>self.limit or node in visited:raise Unknown('analysis_budget_or_cycle')
            if self.query(path)==z3.unsat:continue
            visited=visited|{node};condition=None;abort=node.type==NodeType.THROW;returned=False
            if abort:continue
            for ir in node.irs:
                steps+=1
                if steps>self.limit:raise Unknown('analysis_budget')
                read=lambda v:self.read(v,env,refs,path)
                if type(ir) is Index:
                    if ir.variable_left!=self.account:raise Unknown('other_mapping')
                    self.prove(path,read(ir.variable_right)==env['msg.sender']);refs[ir.lvalue]=self.account
                elif type(ir) is Assignment:
                    self.write(ir.lvalue,read(ir.rvalue),env,refs,callback)
                elif type(ir) is Binary:
                    a,b=read(ir.variable_left),read(ir.variable_right);op=ir.type.value
                    if op in ('+','-'):
                        bits=unsigned_bits(ir.lvalue.type)
                        if not bits:raise Unknown('signed_arithmetic')
                        value=((a+b) if op=='+' else (a-b)) % (2**bits)
                    elif op in ('>=','>','<=','<','==','!='):
                        value={'>=':lambda:a>=b,'>':lambda:a>b,'<=':lambda:a<=b,'<':lambda:a<b,
                               '==':lambda:a==b,'!=':lambda:a!=b}[op]()
                    elif op in ('&&','||') and z3.is_bool(a) and z3.is_bool(b):
                        value=z3.And(a,b) if op=='&&' else z3.Or(a,b)
                    else:raise Unknown('binary_operation')
                    self.write(ir.lvalue,value,env,refs,callback)
                elif type(ir) is Unary and ir.type.value=='!':
                    self.write(ir.lvalue,z3.Not(read(ir.rvalue)),env,refs,callback)
                elif type(ir) is SolidityCall and ir.function.full_name in (
                        'require(bool)','assert(bool)','require(bool,string)','revert()','revert(string)'):
                    if ir.function.full_name.startswith('revert'):abort=True;break
                    path.append(read(ir.arguments[0]))
                    if self.query(path)==z3.unsat:abort=True;break
                elif external(ir):
                    if payout(ir):
                        if callback:raise NotProven('payout_after_callback')
                        self.prove(path,read(ir.destination)==env['msg.sender'])
                        sent=sent+read(ir.call_value)
                    self.prove(path,env[self.account]+sent<=initial+incoming)
                    callback=True
                    if payout(ir):reached.add(ir)
                    if ir.lvalue is not None:
                        self.write(ir.lvalue,self.fresh(ir.lvalue.type,path),env,refs,callback)
                elif type(ir) is Condition:condition=read(ir.value)
                elif type(ir) is Return:returned=True;break
                else:raise Unknown('unsupported_ir')
            if abort:continue
            if returned or not node.sons:
                self.prove(path,env[self.account]+sent<=initial+incoming);continue
            if condition is not None:
                if node.type!=NodeType.IF or node.son_true is None or node.son_false is None:
                    raise Unknown('branch')
                branches=((node.son_true,condition),(node.son_false,z3.Not(condition)))
            elif len(node.sons)==1:branches=((node.sons[0],z3.BoolVal(True)),)
            else:raise Unknown('branch')
            stack.extend((n,dict(env),dict(refs),[*path,c],sent,callback,visited) for n,c in branches)
        return reached


def accounting(contract,limit,timeout):
    accounts=[v for v in contract.state_variables if isinstance(v.type,MappingType)]
    if len(accounts)!=1:raise Unknown('account_inventory')
    account=accounts[0]
    if str(account.type.type_from)!='address' or not unsigned_bits(account.type.type_to):raise Unknown('account_type')
    engine=Accounting(account,limit,timeout);checked=[];reached=set()
    for f in contract.functions_declared:
        if f.is_constructor:continue
        body=irs(f);internal=[ir for ir in body if type(ir) is InternalCall]
        if internal:
            # Only a single no-argument wrapper; no duplicate value credit or
            # caller continuation with stale values can be hidden behind it.
            if (len(body)!=1 or len(internal)!=1 or internal[0].is_modifier_call or f.modifiers
                    or f.parameters or f.returns or internal[0].arguments
                    or internal[0].function.contract!=contract or internal[0].function==f
                    or internal[0].function.parameters or internal[0].function.returns
                    or any(type(ir) is InternalCall for ir in irs(internal[0].function))):
                raise Unknown('internal_accounting_dispatch')
            checked.append(span(f));continue
        if account in f.state_variables_written or any(payout(ir) for ir in body):
            reached.update(engine.function(f));checked.append(span(f))
    if not checked:raise Unknown('empty_account_inventory')
    return reached,dict(mode='prepaid_balance',checks=engine.checks,entry_points=checked,state=span(account))


def main():
    req=json.load(sys.stdin);source=req['source'];solc=Path(req['solc']).resolve()
    artifact=dict(schema='elsa-slither-reentry-v1',backend='slither_z3',status='failed',calls=[],
        source_sha256=hashlib.sha256(source.encode()).hexdigest(),compiler_sha256=hashlib.sha256(solc.read_bytes()).hexdigest(),
        backend_version=importlib.metadata.version('slither-analyzer'),solver_version=z3.get_version_string(),
        dependency_sha256=hashlib.sha256(Path(__file__).with_name('slither_arithmetic_worker.py').read_bytes()).hexdigest())
    artifact['compiler_version']=subprocess.run([str(solc),'--version'],check=True,capture_output=True,text=True).stdout.strip()
    try:
        with tempfile.TemporaryDirectory(prefix='elsa-reentry-') as directory:
            path=Path(directory)/'input.sol';path.write_text(source);slither=Slither(str(path),solc=str(solc))
            if len(slither.source_code)!=1:raise Unknown('multiple_sources')
            rows={}
            for contract in slither.contracts:
                calls=[ir for f in contract.functions_declared if not f.is_constructor for ir in irs(f)
                       if type(ir) is LowLevelCall and payout(ir)]
                if not calls:continue
                try:
                    safe_scope(contract)
                    try:accounted,witness=accounting(contract,req['max_steps'],req['solver_timeout_ms'])
                    except (Unknown,NotProven) as error:accounted=set();witness=None;account_reason=str(error)
                    for call in calls:
                        row=dict(**span(call.expression),status='unknown',reason=account_reason if witness is None else 'unreached_call')
                        if call in accounted:row.update(status='protected',reason='contract_accounting',witness=witness)
                        else:
                            try:row.update(status='protected',reason='contract_mutex',witness=mutex(contract,call,req['max_steps']))
                            except (Unknown,NotProven) as error:row['mutex_reason']=str(error)
                        key=(row['start'],row['length'])
                        if key in rows and rows[key]!=row:row=dict(row,status='unknown',reason='ambiguous_compiler_context')
                        rows[key]=row
                except (Unknown,NotProven) as error:
                    for call in calls:
                        row=dict(**span(call.expression),status='unknown',reason=str(error));rows[(row['start'],row['length'])]=row
            artifact.update(status='ok',calls=[rows[k] for k in sorted(rows)])
    except Exception as error:artifact.update(status='failed',calls=[],reason='compilation_or_analysis_failure',error_type=type(error).__name__)
    return artifact


if __name__=='__main__':print(json.dumps(main(),separators=(',',':')))
