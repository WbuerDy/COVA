"""Read-only, exact-schema 0.4.9 discovery witnesses; never compiler references.

The unlocated SourceUnit remains an unlocated container. Coverage belongs to its
real source-bound children. Unsupported lookup and syntax fail closed.
"""
import re
from .alignment_scopes import verified_ast_context, ScopeIdentityError
from .source_index import _ast_walk, _attrs, _node_kind, _callee, _ungroup_expression
from .semantic_dependencies import _children, _type
from ..compiler.compiler_failure_paths import _Check

BASIS = 'source_ast_unique_lexical'
SCHEMA = 'solc_0_4_9_source_bound_discovery_v1'
SCALAR = r'(?:address|u?int(?:[0-9]+)?|bool|bytes(?:[0-9]+)?)'


class DiscoveryAST:
    def __init__(self, index, file_path):
        self.index, self.file = index, file_path
        self.available = self.source_unit_complete = False
        self.reason = 'unsupported_discovery_schema'
        self.raw, self.parents = {}, {}
        self.check = _Check(index.get('source', ''), index)
        try:
            verified = verified_ast_context(index)
        except (ScopeIdentityError, ValueError, TypeError, KeyError):
            self.reason = 'source_ast_identity_unverified'
            return
        self.raw = verified['raw']
        self.compilation_id = verified['compilation_id']
        root = verified['root']
        version = (index.get('compiler_ast') or {}).get('provenance', {}).get('compiler', {}).get('version', '')
        if (not re.fullmatch(r'0\.4\.9(?:\+[^ ]+)?', version) or set(root) != {'children','name'}
                or any('nodeType' in n for n in self.raw.values()) or len(self.raw)>12000):
            return
        self.parents = {n.get('id'): self.raw.get(p) for n,p in _ast_walk(root) if type(n.get('id')) is int}
        self.available = True
        self.source_unit_complete = self._coverage(root)
        self.reason = None if self.source_unit_complete else 'incomplete_discovery_source_coverage'

    def _coverage(self, root):
        check = self.check
        children = _children(root)
        if not check.covered(children, 0, len(check.source)) or not children:
            return False
        contracts = [n for n in children if _node_kind(n)=='ContractDefinition']
        if not contracts or any(_node_kind(n) not in {'ContractDefinition','PragmaDirective'} for n in children):
            return False
        for contract in contracts:
            attrs = _attrs(contract); span = check.span(contract)
            if (not span or attrs.get('contractKind','contract')!='contract'
                    or 'linearizedBaseContracts' in attrs and attrs['linearizedBaseContracts'] != [contract['id']]):
                return False
            header = re.match(r'contract\s+'+re.escape(attrs.get('name',''))+r'\s*\{',check.masked[slice(*span)])
            members = _children(contract)
            if (not header or check.masked[span[1]-1]!='}'
                    or not check.covered(members,span[0]+header.end(),span[1]-1)
                    or any(_node_kind(n) not in {'VariableDeclaration','FunctionDefinition'} for n in members)):
                return False
        # Full declaration inventory is necessary even when only one function is
        # analyzed: omitted locals cannot be mistaken for builtin/outer symbols.
        for node in self.raw.values():
            kind = _node_kind(node)
            if kind=='VariableDeclaration' and not self._declaration(node): return False
            if kind=='Block' and check.block(node) is None: return False
            if kind=='FunctionDefinition':
                body=next((n for n in _children(node) if _node_kind(n)=='Block'),None)
                span,bspan=check.span(node),check.span(body)
                if not span or not bspan: return False
                header=check.masked[span[0]:bspan[0]]
                lists=[n for n in _children(node) if _node_kind(n)=='ParameterList']
                if len(lists)!=2: return False
                header_parameters=re.match(r'function\s*'+re.escape(_attrs(node).get('name',''))+r'\s*(\([^)]*\))',header)
                if not header_parameters: return False
                declared='('+','.join(check.text(d) or '' for d in _children(lists[0]))+')'
                if re.sub(r'\s+','',declared)!=re.sub(r'\s+','',header_parameters.group(1)): return False
                returns=re.search(r'\breturns\s*(\([^)]*\))',header)
                expected_returns='('+','.join(check.text(d) or '' for d in _children(lists[1]))+')'
                if returns:
                    if re.sub(r'\s+','',expected_returns)!=re.sub(r'\s+','',returns.group(1)): return False
                elif _children(lists[1]): return False
                for group in lists:
                    declarations=_children(group)
                    if declarations:
                        gspan=check.span(group)
                        if not gspan or not check.expr_parts(group,declarations,[',']*(len(declarations)-1),prefix='(',suffix=')'): return False
                if not re.fullmatch(r'function\s*'+re.escape(_attrs(node).get('name',''))+r'\s*\([^)]*\)(?:\s*(?:public|private|internal|external|constant|payable|returns\s*\([^)]*\)))*\s*',header): return False
        return True

    def _supported_type(self, node):
        signature=_type(node)
        return bool(re.fullmatch(SCALAR,signature) or re.fullmatch(r'mapping\(address => uint[0-9]+\)',signature))

    def _declaration(self, node):
        name=_attrs(node).get('name'); text=self.check.text(node)
        if not text or not self._supported_type(node): return False
        if not name:
            parent=self.parents.get(node['id'],{})
            function=self.parents.get(parent.get('id'),{})
            lists=[n for n in _children(function) if _node_kind(n)=='ParameterList']
            return (len(lists)==2 and parent is lists[1] and re.fullmatch(SCALAR,text) is not None
                    and re.sub(r'\buint\b','uint256',re.sub(r'\bint\b','int256',text))==_type(node))
        match=re.fullmatch(r'('+SCALAR+r'|mapping\s*\(\s*address\s*=>\s*uint[0-9]*\s*\))\s+(?:(?:public|private|internal|constant)\s+)*'+re.escape(name), text)
        if not match: return False
        actual=re.sub(r'\s+','',match.group(1))
        actual=re.sub(r'\buint\b','uint256',actual)
        actual=re.sub(r'\bint\b','int256',actual)
        if actual!=re.sub(r'\s+','',_type(node)): return False
        if actual.startswith('mapping('):
            return _node_kind(self.parents.get(node['id'],{}))=='ContractDefinition'
        return True

    def owner(self, node, kind):
        for _ in range(256):
            if _node_kind(node or {})==kind: return node
            node=self.parents.get((node or {}).get('id'))
            if node is None: return None
        return None

    def _witness(self, node, declaration):
        return dict(declaration_id=declaration['id'], identifier_ast_id=node['id'], basis=BASIS,
                    snapshot_id=self.index['snapshot_id'], compilation_id=self.compilation_id)

    def reference(self, node):
        attrs=_attrs(node)
        if (not self.available or not self.source_unit_complete or _node_kind(node)!='Identifier'
                or self.raw.get(node.get('id')) is not node): return None
        name=attrs.get('name',attrs.get('value'))
        if self.check.text(node)!=name or not self._supported_type(node): return None
        contract=self.owner(node,'ContractDefinition'); function=self.owner(node,'FunctionDefinition')
        if contract is None or function is None: return None
        declarations=[]
        for candidate in self.raw.values():
            if _attrs(candidate).get('name')!=name: continue
            if self.owner(candidate,'ContractDefinition') is not contract: continue
            owner=self.owner(candidate,'FunctionDefinition')
            if owner is not None and owner is not function and _node_kind(candidate)!='FunctionDefinition': continue
            declarations.append(candidate)
        if len(declarations)!=1: return None
        declaration=declarations[0]
        if _node_kind(declaration)!='VariableDeclaration' or _type(declaration)!=_type(node): return None
        if 'referencedDeclaration' in attrs:
            if type(attrs['referencedDeclaration']) is not int or attrs['referencedDeclaration']!=declaration['id']: return None
            return dict(self._witness(node,declaration),basis='compiler_ast')
        parent=self.parents.get(declaration['id'],{})
        if _node_kind(parent)=='VariableDeclarationStatement':
            block=self.parents.get(parent['id'],{})
            if self.parents.get(block.get('id')) is not function: return None
            if self.check.span(parent)[1]>self.check.span(node)[0]: return None
        elif _node_kind(parent) not in {'ContractDefinition','ParameterList'}: return None
        return self._witness(node,declaration)

    def is_state(self, declaration):
        if not self.available or not self.source_unit_complete or _node_kind(declaration)!='VariableDeclaration': return False
        parent=self.parents.get(declaration.get('id'),{})
        expected=_node_kind(parent)=='ContractDefinition'
        attrs=_attrs(declaration)
        if 'stateVariable' in attrs: return attrs['stateVariable'] is expected and expected
        return expected

    def _missing(self, node):
        return (self.available and self.source_unit_complete and self.raw.get(node.get('id')) is node
                and 'referencedDeclaration' not in _attrs(node))

    def _unshadowed(self, name):
        return not any(_attrs(n).get('name')==name for n in self.raw.values())

    def native_identifier(self, node, names):
        name=_attrs(node).get('value')
        signatures={'suicide':'function (address)', 'sha3':'function () returns (bytes32)'}
        if (self._missing(node) and _node_kind(node)=='Identifier' and name in names and name in signatures
                and _type(node)==signatures[name] and self.check.text(node)==name and self._unshadowed(name)):
            return name
        return None

    def magic(self, node):
        if not self._missing(node): return None
        if _node_kind(node)=='Identifier':
            if _attrs(node).get('value')=='now' and _type(node)=='uint256' and self.check.text(node)=='now' and self._unshadowed('now'): return 'block.timestamp'
            return None
        if _node_kind(node)!='MemberAccess': return None
        base=_callee(node); name=_attrs(base).get('value'); member=_attrs(node).get('member_name')
        expected={('tx','origin'):'address',('msg','sender'):'address',('msg','value'):'uint256',('block','timestamp'):'uint256',('block','number'):'uint256'}
        if ((name,member) in expected and self._missing(base) and _node_kind(base)=='Identifier'
                and _type(base)==name and _type(node)==expected[name,member] and self._unshadowed(name)
                and self.check.text(base)==name and self.check.expr_parts(node,[base],[],suffix='.'+member)):
            return name+'.'+member
        return None

    def address(self, node):
        node=_ungroup_expression(node)
        return _type(node)=='address' and bool(self.reference(node) or self.magic(node) in {'msg.sender','tx.origin'})

    def _address_member(self, node):
        member=_attrs(node).get('member_name'); base=_callee(node)
        signatures={'call':'function () payable returns (bool)', 'callcode':'function () payable returns (bool)',
                    'delegatecall':'function () returns (bool)', 'send':'function (uint256) returns (bool)'}
        if (self._missing(node) and _node_kind(node)=='MemberAccess' and member in signatures
                and _type(node)==signatures[member] and self.address(base)
                and self.check.expr_parts(node,[base],[],suffix='.'+member)):
            return member
        return None

    def call_configuration(self, node, depth=0):
        if depth>16 or _node_kind(node)!='FunctionCall': return False
        setter=_callee(node); member=_attrs(setter).get('member_name'); base=_callee(setter)
        parts=self.check.call(node)
        return bool(self._missing(setter) and _node_kind(setter)=='MemberAccess' and member in {'value','gas'}
            and parts and len(parts[1])==1 and _type(node)==_type(base) and _type(node).startswith('function (')
            and _type(setter)=='function (uint256) returns ('+_type(node)+')'
            and self.check.expr_parts(setter,[base],[],suffix='.'+member)
            and (self._address_member(base) or self.call_configuration(base,depth+1)))

    def native_call(self, node):
        if _node_kind(node)!='FunctionCall' or self.call_configuration(node): return None
        parts=self.check.call(node)
        if not parts: return None
        callee,arguments=parts
        direct=self.native_identifier(callee,{'suicide','sha3'})
        if direct=='suicide' and len(arguments)==1 and self.address(arguments[0]): return dict(role='suicide',recipient=arguments[0],basis=SCHEMA)
        if direct=='sha3': return dict(role='sha3',basis=SCHEMA)
        value=None
        for _ in range(17):
            if not self.call_configuration(callee): break
            setter=_callee(callee)
            if _attrs(setter).get('member_name')=='value': value=_children(callee)[1]
            callee=_callee(setter)
        role=self._address_member(callee)
        if role=='send':
            if len(arguments)!=1: return None
            value=arguments[0]
        if role: return dict(role=role,recipient=_callee(callee),value=value,basis=SCHEMA)
        return None
