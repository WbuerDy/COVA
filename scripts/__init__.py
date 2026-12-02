"""Grouped commands with lazy legacy import compatibility."""
from pathlib import Path

from contract_evidence._compat import alias_module, register_aliases
from contract_evidence.common.paths import PROJECT_ROOT, SCRIPT_PATHS

_ALIASES = {
    'scripts.' + Path(name).stem: Path(relative).with_suffix('').as_posix().replace('/', '.')
    for name, relative in SCRIPT_PATHS.items()
}
register_aliases(_ALIASES)


def script_sources(root=PROJECT_ROOT):
    """Inventory command sources and package bootstraps without importing them."""
    return sorted(path for path in (Path(root) / 'scripts').rglob('*.py')
                  if '__pycache__' not in path.parts)


def __getattr__(name):
    return alias_module(__name__, name)
