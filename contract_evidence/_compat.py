"""Lazy, exact legacy imports that retain canonical module identity and metadata."""
import importlib
import importlib.util
import sys
from importlib.machinery import ModuleSpec


_ALIASES = {}


class _AliasLoader:
    def __init__(self, alias, canonical):
        self.alias = alias
        self.canonical = canonical

    def create_module(self, spec):
        module = importlib.import_module(self.canonical)
        self.canonical_spec = module.__spec__
        return module

    def exec_module(self, module):
        # Import machinery temporarily assigns the alias spec to the returned
        # module. Keep the original loader/spec so reload and find_spec see the
        # actual implementation, regardless of which name was imported first.
        module.__spec__ = self.canonical_spec
        sys.modules[self.alias] = module


class _AliasFinder:
    def find_spec(self, fullname, path=None, target=None):
        canonical = _ALIASES.get(fullname)
        if canonical is None:
            return None
        original = importlib.util.find_spec(canonical)
        if original is None:
            return None
        spec = ModuleSpec(canonical, _AliasLoader(fullname, canonical), origin=original.origin)
        spec.has_location = original.has_location
        spec.cached = original.cached
        return spec


_FINDER = _AliasFinder()


def register_aliases(mapping):
    """Register exact fully qualified old→canonical module names, without loading them."""
    for alias, canonical in mapping.items():
        if alias == canonical:
            raise ValueError(f'Alias must differ from its canonical module: {alias}')
        previous = _ALIASES.get(alias)
        if previous is not None and previous != canonical:
            raise ValueError(f'Alias already registered: {alias}')
    _ALIASES.update(mapping)
    if _FINDER not in sys.meta_path:
        sys.meta_path.insert(0, _FINDER)


def alias_module(package, name):
    """Resolve a registered package attribute lazily, as used by package __getattr__."""
    alias = package + '.' + name
    if alias not in _ALIASES:
        raise AttributeError(f'module {package!r} has no attribute {name!r}')
    module = importlib.import_module(alias)
    setattr(sys.modules[package], name, module)
    return module
