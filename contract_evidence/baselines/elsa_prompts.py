"""Load only audited, hash-checked author functions and prompt expressions.

No author module is imported: several perform filesystem work at import time.
The source-access fix bypasses the author's broken long-source file lookup while
retaining the exact One-Shot prompt expression and complete cleaned source.
"""
import ast
from collections import Counter
import copy
import hashlib
import io
import json
from pathlib import Path
import re


TOOLS = ('mythril', 'slither', 'smartcheck')
ONE_SHOT = 'smartbugs_curated/LLM-assisted/one_shot/GPT-3_5_turbo/'
FILTER = 'smartbugs_curated/important_extract_filter/'


class AuthorAssets:
    """Explicit frozen ``code_root`` and ``manifest`` paths, with no fallback."""

    def __init__(self, config):
        if not isinstance(config, dict):
            raise ValueError('author_assets must specify frozen code_root and manifest')
        self.root = Path(config['code_root'])
        manifest_path = Path(config['manifest'])
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes)
        self.expected = {item['path']: item['sha256'] for item in manifest}
        self.provenance = dict(code_root=str(self.root), manifest=str(manifest_path),
                               manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(), files={})
        self.trees = {}
        self.namespace = dict(Counter=Counter, re=re, MAX_TOKENS=4096, V_NULL='v_null')
        for relative, names in [
            (ONE_SHOT + 'mythril.py', ['clean_solidity_comments', 'clean_mythril_output', 'tally_votes', 'arg_max']),
            ('smartbugs_curated/sol_process/solc-analysis.py', ['remove_unwanted_content']),
            ('smartbugs_curated/sol_process/solc-process.py', ['split_content']),
            ('ZKP_contract/LLM-assisted/one_shot/GPT-3_5_turbo/Weighted_Integration.py', ['select_final_vulnerability']),
            (FILTER + 'slither.py', ['process_line', 'process_content']),
            (FILTER + 'smartcheck.py', ['strip_source_paths']),
        ]:
            tree = self.tree(relative)
            nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
            if len(nodes) != len(names):
                raise ValueError('Missing audited author functions: ' + relative)
            exec(compile(ast.Module(body=nodes, type_ignores=[]), str(self.root / relative), 'exec'), self.namespace)
        self.prompts = {}
        self.parser = None
        for tool in TOOLS:
            function = self.function(ONE_SHOT + tool + '.py', 'analyze_common_vulnerabilities_with_gpt')
            expression = next(node.value for node in function.body if isinstance(node, ast.Assign)
                              and any(isinstance(target, ast.Name) and target.id == 'prompt' for target in node.targets))
            self.prompts[tool] = compile(ast.Expression(expression), '<author-one-shot-prompt>', 'eval')
            parser = next(node.value for node in reversed(function.body) if isinstance(node, ast.Return))
            if tool == 'mythril':
                self.parser = compile(ast.Expression(parser), '<author-trial-parser>', 'eval')
        summary = self.function('smartbugs_curated/sol_process/solc-process.py', 'summarize_content')
        call = next(node for node in ast.walk(summary) if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute) and node.func.attr == 'create')
        messages = next(keyword.value for keyword in call.keywords if keyword.arg == 'messages')
        self.summary = compile(ast.Expression(messages), '<author-summary-messages>', 'eval')
        smartcheck = self.tree(FILTER + 'smartcheck.py')
        self.exclude_patterns = ast.literal_eval(next(node.value for node in smartcheck.body
            if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == 'exclude_patterns'
                                                     for target in node.targets)))
        # The original Mythril filter operates on lines and a file writer. Extract
        # only that loop, leaving directory iteration and all I/O outside execution.
        function = self.function(FILTER + 'mythril.py', 'filter_analysis_results')
        line_loop = next(node for node in ast.walk(function) if isinstance(node, ast.For)
                         and isinstance(node.target, ast.Name) and node.target.id == 'line')
        self.mythril_filter = compile(ast.Module(body=[line_loop], type_ignores=[]), '<author-mythril-filter>', 'exec')

    def tree(self, relative):
        if relative not in self.trees:
            data = (self.root / relative).read_bytes()
            actual = hashlib.sha256(data).hexdigest()
            if self.expected.get(relative) != actual:
                raise ValueError('Author source hash mismatch: ' + relative)
            self.provenance['files'][relative] = actual
            self.trees[relative] = ast.parse(data, filename=str(self.root / relative))
        return self.trees[relative]

    def function(self, relative, name):
        return next(node for node in self.tree(relative).body if isinstance(node, ast.FunctionDef) and node.name == name)

    def clean_source(self, source):
        return self.namespace['clean_solidity_comments'](source)

    def structure_chunks(self, compiler_ast):
        # Match the eight-character frozen c001.sol wrapper length so neutral
        # naming does not perturb the author's character-estimated chunking.
        wrapper = {'sources': {'code.sol': {'AST': copy.deepcopy(compiler_ast)}}}
        self.namespace['remove_unwanted_content'](wrapper)
        content = json.dumps(wrapper, indent=4)
        return self.namespace['split_content'](content)

    def summary_messages(self, content):
        return eval(self.summary, {}, {'content': content})

    def trial_messages(self, tool, report, source, structure):
        text = json.dumps(report, indent=2) if isinstance(report, dict) else report
        prompt = eval(self.prompts[tool], {}, dict(solidity_response=source, structure_hint=structure,
                                                 **{tool + '_output_str': text}))
        return [dict(role='user', content=prompt)]

    def parse_trial(self, response):
        if not isinstance(response, str):
            return None
        return eval(self.parser, {'re': re}, {'gpt_response': response})

    def tally_votes(self, trials):
        return self.namespace['tally_votes'](trials)

    def arg_max(self, votes):
        return self.namespace['arg_max'](votes)

    def select_final_vulnerability(self, mythril, slither, smartcheck):
        return self.namespace['select_final_vulnerability'](mythril, slither, smartcheck)

    def filter_report(self, tool, text):
        if tool == 'slither':
            filtered = self.namespace['process_content'](text).strip()
            return self.namespace['clean_mythril_output'](filtered)
        if tool == 'smartcheck':
            lines = text.lstrip('\ufeff').splitlines(keepends=True)[1:]
            filtered = ''.join(self.namespace['strip_source_paths'](line) for line in lines
                               if not any(re.search(pattern, line) for pattern in self.exclude_patterns)).strip()
            return self.namespace['clean_mythril_output'](filtered)
        output = io.StringIO()
        exec(self.mythril_filter, {'re': re}, dict(lines=text.splitlines(keepends=True), outfile=output))
        return self.namespace['clean_mythril_output'](output.getvalue().strip())
