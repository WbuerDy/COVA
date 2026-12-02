#!/usr/bin/env python3
"""Bounded unsigned pre-operation range proofs over real SlithIR and Z3.

An UNSAT query proves no wrap at the modeled operation, not contract safety.
All source locations and solver details stay in this local artifact.
"""
import hashlib
import importlib.metadata
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import z3
from slither import Slither
from slither.core.cfg.node import NodeType
from slither.core.declarations.solidity_variables import SolidityVariable
from slither.core.expressions import (AssignmentOperation, BinaryOperation, Identifier,
    IndexAccess, Literal, MemberAccess, TupleExpression, UnaryOperation)
from slither.core.solidity_types import MappingType
from slither.core.variables.local_variable import LocalVariable
from slither.core.variables.state_variable import StateVariable
from slither.slithir.operations import Assignment, Binary, Condition, Index, InternalCall, LibraryCall, Return, SolidityCall, Unary
from slither.slithir.variables import Constant, ReferenceVariable, TemporaryVariable


class Unsupported(Exception):
    pass


def span(value):
    mapping = value.source_mapping
    return dict(start=mapping.start, length=mapping.length)


def unsigned_bits(typ):
    match = re.fullmatch(r'uint(\d+)', str(typ))
    return int(match[1]) if match and 8 <= int(match[1]) <= 256 and int(match[1]) % 8 == 0 else None


def sort(typ):
    bits = unsigned_bits(typ)
    if bits:
        return z3.BitVecSort(bits)
    if str(typ) == 'bool':
        return z3.BoolSort()
    if str(typ) in ('address', 'address payable'):
        return z3.BitVecSort(160)
    if isinstance(typ, MappingType) and not isinstance(typ.type_to, MappingType):
        return z3.ArraySort(sort(typ.type_from), sort(typ.type_to))
    raise Unsupported('unsupported_type')


def scope(function):
    return (function.is_implemented and function.entry_point is not None and not function.is_constructor
            and not function.modifiers and not function.contract.inheritance and not function.contract.derived_contracts
            and not function.is_virtual and all(n.type not in (NodeType.ASSEMBLY, NodeType.IFLOOP,
                NodeType.STARTLOOP, NodeType.ENDLOOP) for n in function.nodes))


def read_only_expression(expression):
    """Only explicit effect-free syntax; never infer purity from a name.

    SlithIR can linearize RHS writes/calls of &&/||. Evaluating such IR
    unconditionally can invent value facts and path constraints. The same
    restriction avoids relying on evaluation order of mixed assignments.
    """
    if type(expression) in (Identifier, Literal):
        return True
    if type(expression) in (BinaryOperation, IndexAccess):
        return (read_only_expression(expression.expression_left)
                and read_only_expression(expression.expression_right))
    if type(expression) is MemberAccess:
        return read_only_expression(expression.expression)
    if type(expression) is UnaryOperation:
        return str(expression.type) == '!' and read_only_expression(expression.expression)
    if type(expression) is TupleExpression:
        return all(read_only_expression(item) for item in expression.expressions)
    return False


class Analyzer:
    def __init__(self, max_steps, solver_timeout_ms):
        self.max_steps = max_steps
        self.timeout = solver_timeout_ms
        self.cache = {}

    def query(self, path, condition=None):
        if self.timeout <= 0:
            raise Unsupported('solver_budget')
        solver = z3.Solver()
        solver.set(timeout=self.timeout)
        solver.add(*path)
        if condition is not None:
            solver.add(condition)
        result = solver.check()
        if result == z3.unknown:
            raise Unsupported('solver_unknown')
        return result

    def read(self, variable, env, refs, expected=None):
        if isinstance(variable, Constant):
            raw = variable.value
            if type(raw) is bool:
                return z3.BoolVal(raw)
            if type(raw) is int and raw >= 0:
                target = expected if expected is not None else sort(variable.type)
                if not z3.is_bv_sort(target) or raw >= 2 ** target.size():
                    raise Unsupported('constant_conversion')
                return z3.BitVecVal(raw, target.size())
            raise Unsupported('unsupported_constant')
        if isinstance(variable, ReferenceVariable):
            if variable not in refs:
                raise Unsupported('unbound_reference')
            base, key = refs[variable]
            return z3.Select(self.read(base, env, refs), key)
        if variable not in env:
            if isinstance(variable, (StateVariable, SolidityVariable)):
                env[variable] = z3.FreshConst(sort(variable.type), prefix='incoming')
            else:
                raise Unsupported('uninitialized_value')
        value = env[variable]
        if expected is not None and value.sort() != expected:
            raise Unsupported('implicit_conversion')
        return value

    def write(self, variable, value, env, refs):
        if value.sort() != sort(variable.type):
            raise Unsupported('assignment_conversion')
        if isinstance(variable, ReferenceVariable):
            if variable not in refs:
                raise Unsupported('unbound_reference')
            base, key = refs[variable]
            env[base] = z3.Store(self.read(base, env, refs), key, value)
        elif isinstance(variable, (StateVariable, TemporaryVariable, LocalVariable)):
            if isinstance(variable, LocalVariable) and variable.location == 'storage':
                raise Unsupported('storage_alias')
            env[variable] = value
        else:
            raise Unsupported('unsupported_write')

    def call_target(self, ir, caller):
        target = ir.function
        if (type(ir) not in (InternalCall, LibraryCall) or target is None
                or getattr(ir, 'is_modifier_call', False) or target.visibility not in ('internal', 'private')
                or not scope(target) or target.state_variables_read or target.state_variables_written
                or len(ir.arguments) != len(target.parameters) or len(target.returns) > 1
                or any(not isinstance(arg, (LocalVariable, StateVariable, Constant, SolidityVariable))
                       for arg in ir.arguments)
                or type(ir) is InternalCall and target.contract != caller.contract
                or type(ir) is LibraryCall and not target.contract.is_library):
            raise Unsupported('unsupported_call_target')
        for var in [*target.parameters, *target.returns]:
            if isinstance(var.type, MappingType) or var.location == 'storage':
                raise Unsupported('reference_parameter')
            sort(var.type)
        return target

    def function(self, function, active=()):
        if function in self.cache:
            return self.cache[function]
        finding_irs = [ir for n in function.nodes for ir in n.irs
                      if isinstance(ir, Binary) and ir.type.value in ('+', '-')
                      or type(ir) in (InternalCall, LibraryCall)]
        rows = {}
        for ir in finding_irs:
            row = dict(**span(ir.expression), kind='operation' if isinstance(ir, Binary) else 'call',
                       status='unknown', reason='unreached_or_unmodeled', queries=0)
            if isinstance(ir, Binary):
                row.update(operator=ir.type.value, bits=unsigned_bits(ir.lvalue.type))
            else:
                row['target'] = span(ir.function) if ir.function is not None else None
            rows[ir] = row
        result = dict(findings=list(rows.values()), summary='unknown', reason='unsupported_function_scope')
        if function in active or len(active) >= 8 or not scope(function):
            return result
        seen = {}
        steps = 0
        try:
            # Check before traversal, including nodes later deemed unreachable.
            # A conditional call may otherwise falsely constrain the path before
            # the short-circuit Binary is reached and its effects are noticed.
            for node in function.nodes:
                for ir in node.irs:
                    if isinstance(ir, Binary):
                        expression = ir.expression
                        if type(expression) is AssignmentOperation:
                            valid = (read_only_expression(expression.expression_left)
                                     and read_only_expression(expression.expression_right))
                        else:
                            valid = read_only_expression(expression)
                        if not valid:
                            raise Unsupported('effectful_or_unmodeled_expression')
            env = {p: z3.FreshConst(sort(p.type), prefix='argument') for p in function.parameters}
            # Return variables are default initialized, unlike incoming state.
            for var in function.returns:
                typ = sort(var.type)
                env[var] = z3.BoolVal(False) if typ == z3.BoolSort() else z3.BitVecVal(0, typ.size())
            stack = [(function.entry_point, env, {}, (), frozenset())]
            while stack:
                node, env, refs, path, visited = stack.pop()
                steps += 1
                if steps > self.max_steps:
                    raise Unsupported('analysis_budget')
                if node in visited:
                    raise Unsupported('cyclic_control_flow')
                if self.query(path) == z3.unsat:
                    continue
                visited = visited | {node}
                condition = None
                stopped = node.type == NodeType.THROW
                if stopped:
                    continue
                for ir in node.irs:
                    steps += 1
                    if steps > self.max_steps:
                        raise Unsupported('analysis_budget')
                    if isinstance(ir, Index):
                        if not isinstance(ir.variable_left, StateVariable) or not isinstance(ir.variable_left.type, MappingType):
                            raise Unsupported('unsupported_index')
                        array = self.read(ir.variable_left, env, refs)
                        key = self.read(ir.variable_right, env, refs, array.domain())
                        refs[ir.lvalue] = (ir.variable_left, key)
                    elif isinstance(ir, Assignment):
                        self.write(ir.lvalue, self.read(ir.rvalue, env, refs, sort(ir.lvalue.type)), env, refs)
                    elif isinstance(ir, Binary):
                        op = ir.type.value
                        # Constants use the compiler's result width for numeric
                        # arithmetic, or the nonconstant operand's comparison type.
                        operand_type = ir.lvalue.type if op in ('+', '-') else (
                            ir.variable_right.type if isinstance(ir.variable_left, Constant) else ir.variable_left.type)
                        typ = sort(operand_type)
                        a = self.read(ir.variable_left, env, refs, typ)
                        b = self.read(ir.variable_right, env, refs, typ)
                        if op in ('+', '-'):
                            if unsigned_bits(ir.lvalue.type) is None:
                                raise Unsupported('signed_or_unknown_arithmetic')
                            value = a + b if op == '+' else a - b
                            risk = z3.ULT(value, a) if op == '+' else z3.ULT(a, b)
                            status = 'all_values_in_range' if self.query(path, risk) == z3.unsat else 'not_proven'
                            seen.setdefault(ir, []).append(status)
                            rows[ir]['queries'] += 1
                        elif op in ('&&', '||') and z3.is_bool(a) and z3.is_bool(b):
                            value = z3.And(a, b) if op == '&&' else z3.Or(a, b)
                        elif op in ('==', '!='):
                            value = a == b if op == '==' else a != b
                        elif op in ('<', '<=', '>', '>=') and unsigned_bits(operand_type):
                            value = {'<': z3.ULT, '<=': z3.ULE, '>': z3.UGT, '>=': z3.UGE}[op](a, b)
                        else:
                            raise Unsupported('unsupported_binary')
                        self.write(ir.lvalue, value, env, refs)
                    elif isinstance(ir, Unary) and ir.type.value == '!':
                        value = self.read(ir.rvalue, env, refs)
                        if not z3.is_bool(value):
                            raise Unsupported('nonboolean_negation')
                        self.write(ir.lvalue, z3.Not(value), env, refs)
                    elif isinstance(ir, SolidityCall) and ir.function.full_name in (
                            'require(bool)', 'require(bool,string)', 'assert(bool)', 'revert()', 'revert(string)'):
                        if ir.function.full_name.startswith('revert('):
                            stopped = True
                            break
                        value = self.read(ir.arguments[0], env, refs)
                        if not z3.is_bool(value):
                            raise Unsupported('nonboolean_guard')
                        path = (*path, value)
                        if self.query(path) == z3.unsat:
                            stopped = True
                            break
                    elif isinstance(ir, Condition):
                        condition = self.read(ir.value, env, refs)
                        if not z3.is_bool(condition):
                            raise Unsupported('nonboolean_condition')
                    elif type(ir) in (InternalCall, LibraryCall):
                        target = self.call_target(ir, function)
                        # Arguments are compiler-bound; a universal callee proof
                        # is stronger than a proof under chosen argument values.
                        for arg, parameter in zip(ir.arguments, target.parameters):
                            self.read(arg, env, refs, sort(parameter.type))
                        summary = self.function(target, (*active, function))
                        seen.setdefault(ir, []).append(summary['summary'])
                        rows[ir]['queries'] += 1
                        if summary['summary'] == 'unknown':
                            raise Unsupported('unknown_callee')
                        if ir.lvalue is not None:
                            # Do not invent a return relation: any value of the
                            # declared type overapproximates successful returns.
                            self.write(ir.lvalue, z3.FreshConst(sort(ir.lvalue.type), prefix='return'), env, refs)
                    elif isinstance(ir, Return):
                        stopped = True
                        break
                    else:
                        raise Unsupported('unsupported_ir')
                if stopped:
                    continue
                if condition is not None:
                    if node.type != NodeType.IF or node.son_true is None or node.son_false is None:
                        raise Unsupported('unsupported_branch')
                    stack.extend((son, dict(env), dict(refs), (*path, cond), visited)
                                 for son, cond in ((node.son_true, condition), (node.son_false, z3.Not(condition))))
                elif len(node.sons) <= 1:
                    stack.extend((son, dict(env), dict(refs), path, visited) for son in node.sons)
                else:
                    raise Unsupported('unsupported_branch')
            for ir, statuses in seen.items():
                rows[ir].update(status='all_values_in_range' if all(s == 'all_values_in_range' for s in statuses)
                                else 'unknown' if 'unknown' in statuses else 'not_proven', reason='modeled_entry_paths')
            states = [r['status'] for r in rows.values()]
            result.update(summary='unknown' if not states or 'unknown' in states else
                          'all_values_in_range' if all(s == 'all_values_in_range' for s in states) else 'not_proven',
                          reason='modeled_entry_paths')
        except Unsupported as error:
            result['reason'] = str(error)
            for row in rows.values():
                row.update(status='unknown', reason=str(error))
        result['steps'] = steps
        self.cache[function] = result
        return result


def main():
    request = json.load(sys.stdin)
    source, solc = request['source'], Path(request['solc']).resolve()
    artifact = dict(schema='elsa-slither-arithmetic-v1', backend='slither_z3',
        source_sha256=hashlib.sha256(source.encode()).hexdigest(), compiler_sha256=hashlib.sha256(solc.read_bytes()).hexdigest(),
        backend_version=importlib.metadata.version('slither-analyzer'), solver_version=z3.get_version_string(),
        max_steps=request['max_steps'], solver_timeout_ms=request['solver_timeout_ms'], findings=[], status='failed')
    artifact['compiler_version'] = subprocess.run([str(solc), '--version'], check=True, capture_output=True, text=True).stdout.strip()
    try:
        with tempfile.TemporaryDirectory(prefix='elsa-arithmetic-') as directory:
            path = Path(directory) / 'input.sol'
            path.write_text(source)
            slither = Slither(str(path), solc=str(solc))
            if len(slither.source_code) != 1:
                artifact['reason'] = 'multiple_source_files'
                return artifact
            analyzer = Analyzer(request['max_steps'], request['solver_timeout_ms'])
            findings = {}
            for contract in slither.contracts:
                for function in contract.functions_declared:
                    result = analyzer.function(function)
                    for row in result['findings']:
                        key = (row['start'], row['length'], row['kind'])
                        if key in findings and findings[key] != row:
                            row = dict(row, status='unknown', reason='ambiguous_compiler_context')
                        findings[key] = row
            artifact.update(status='ok', findings=[findings[key] for key in sorted(findings)])
    except Exception as error:
        artifact.update(status='failed', findings=[], reason='compilation_or_analysis_failure', error_type=type(error).__name__)
    return artifact


if __name__ == '__main__':
    print(json.dumps(main(), separators=(',', ':')))
