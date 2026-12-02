"""Reconstruct ELSA reports only from frozen native analyzer artifacts."""
import copy
import hashlib
import json
from pathlib import Path

from contract_evidence.baselines.elsa_prompts import AuthorAssets, TOOLS
from contract_evidence.common.schema import source_digest


def prepare_elsa_inputs(record, frozen_raw, author_assets):
    """Return ``tool_reports`` and provenance without inspecting labels/evidence.

    ``frozen_raw`` is the matching audit sample (with source_sha256 and tools),
    or its three ``tools`` entries. Each entry requires tool/status/archive and
    artifacts [{file, exists, sha256}]. Pass the entire sample in production so
    the source hash is checked too. Native status and diagnostics are retained
    even when a partial export contains usable findings.
    """
    if isinstance(frozen_raw, dict):
        if frozen_raw.get('source_sha256') != source_digest(record['source']):
            raise ValueError('Frozen native source hash mismatch')
        frozen_raw = frozen_raw['tools']
    if (not isinstance(frozen_raw, list) or len(frozen_raw) != 3
            or {run.get('tool') for run in frozen_raw} != set(TOOLS)):
        raise ValueError('Frozen reports must contain exactly the three registered tools')
    assets = AuthorAssets(author_assets)
    reports = {}
    provenance = dict(source_sha256=source_digest(record['source']), author=assets.provenance, tools={},
                      decoding='native UTF-8 text; strip BOM instead of author latin-1 reread of UTF-8 filter files')
    for run in frozen_raw:
        tool, status = run['tool'], run['status']
        archive = Path(run['archive'])
        files = {}
        artifacts = {item['file']: item for item in run['artifacts']}
        for name in ('stdout.txt', 'stderr.txt', 'execution.json'):
            item = artifacts.get(name)
            if item is None:
                raise ValueError('Missing frozen native artifact metadata: ' + tool + '/' + name)
            if not item['exists']:
                if (archive / name).exists():
                    raise ValueError('Unexpected native artifact after freeze: ' + tool + '/' + name)
                files[name] = ''
                continue
            data = (archive / name).read_bytes()
            if hashlib.sha256(data).hexdigest() != item['sha256']:
                raise ValueError('Native artifact hash mismatch: ' + tool + '/' + name)
            files[name] = data.decode('utf-8-sig', errors='replace')
        stdout, stderr = files['stdout.txt'], files['stderr.txt']
        diagnostics = [stderr] if stderr else []
        rendered = ''
        renderer = None
        try:
            if tool == 'mythril' and stdout.strip():
                raw = json.loads(stdout)
                issues = raw.get('issues')
                if isinstance(issues, list) and (issues or status == 'ok' and raw.get('success') is True):
                    from jinja2 import Environment
                    template_path = Path(author_assets['mythril_template'])
                    template = template_path.read_bytes()
                    template_hash = hashlib.sha256(template).hexdigest()
                    expected = author_assets.get('mythril_template_sha256')
                    if expected is not None and expected != template_hash:
                        raise ValueError('Mythril renderer template hash mismatch')
                    renderer = dict(path=str(template_path), sha256=template_hash)
                    rendered = Environment(trim_blocks=True).from_string(template.decode()).render(
                        issues=sorted(issues, key=lambda issue: (issue['address'], issue['title'])))
            elif tool == 'slither' and stdout.strip():
                raw = json.loads(stdout)
                detectors = raw.get('results', {}).get('detectors')
                if isinstance(detectors, list):
                    rendered = '\n'.join('Detector: ' + item['check'] + '\n' + item['description'] for item in detectors)
            elif tool == 'smartcheck' and stdout.strip():
                rendered = stdout + ('\n' + stderr if stderr else '')
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError) as error:
            diagnostics.append('Unusable native export: ' + str(error))
        text = assets.filter_report(tool, rendered) if rendered else ''
        tool_provenance = dict(archive=str(archive), artifacts=copy.deepcopy(run['artifacts']),
                               renderer=renderer, rendered_sha256=source_digest(rendered),
                               text_sha256=source_digest(text), source_sha256=source_digest(record['source']))
        reports[tool] = dict(tool=tool, status=status, available=bool(text), text=text,
                             diagnostics=diagnostics, native_execution=files['execution.json'],
                             provenance=tool_provenance)
        provenance['tools'][tool] = tool_provenance
    return dict(tool_reports=reports, provenance=provenance)
