"""Version/configuration-bound, partial analyzer capability declarations.

Profiles and their sources are local audit material. Consumers receive only
category-level states. Absence, mismatch and inconclusive evidence mean unknown,
not unsupported. Capability never establishes execution coverage or safety.
"""
import copy
import re

from contract_evidence.common.schema import digest


_STATES = {'supported', 'unsupported', 'unknown'}
_POSITIVE = {'installed_rule', 'versioned_documentation', 'positive_control'}
_NEGATIVE = {'explicit_exclusion', 'versioned_unsupported_documentation'}
_PLACEHOLDERS = ('source', 'workspace', 'filename', 'compiler', 'compiler_version')


def build_profile(tool, version, argv_template, claims):
    """Build an auditable partial profile from explicit, version-bound claims."""
    if not isinstance(tool, str) or not tool.strip() or not isinstance(version, dict) or not version:
        raise ValueError('A tool and observed version metadata are required')
    if (not isinstance(argv_template, list) or not argv_template or
            any(not isinstance(x, str) or not x or '\0' in x for x in argv_template)):
        raise ValueError('An exact argv template is required')
    if not isinstance(claims, list):
        raise ValueError('Claims must be a list')
    categories = {}
    for claim in claims:
        if not isinstance(claim, dict) or set(claim) != {'category', 'status', 'basis'}:
            raise ValueError('Each claim requires category, status and basis')
        category, status, basis = claim['category'], claim['status'], claim['basis']
        if (not isinstance(category, str) or not category.strip() or category in categories or
                status not in _STATES or not isinstance(basis, list)):
            raise ValueError('Invalid or duplicate capability claim')
        allowed = _POSITIVE if status == 'supported' else _NEGATIVE if status == 'unsupported' else _POSITIVE | _NEGATIVE
        if status != 'unknown' and not basis:
            raise ValueError('Resolved capability requires evidence')
        for source in basis:
            if (not isinstance(source, dict) or set(source) != {'kind', 'reference', 'sha256'} or
                    source['kind'] not in allowed or not isinstance(source['reference'], str) or
                    not source['reference'].strip() or not isinstance(source['sha256'], str) or
                    not re.fullmatch(r'[0-9a-f]{64}', source['sha256'])):
                raise ValueError('Capability basis is not an applicable versioned source')
        categories[category] = dict(status=status, basis=copy.deepcopy(basis))
    result = dict(schema_version=1, tool=tool, version_sha256=digest(version),
                  argv_template=list(argv_template), categories=categories)
    return dict(result, profile_sha256=digest(result))


def _matches(template, actual):
    if not isinstance(actual, list) or len(template) != len(actual):
        return False
    for expected, observed in zip(template, actual):
        if not isinstance(observed, str):
            return False
        pattern = re.escape(expected)
        for name in _PLACEHOLDERS:
            pattern = pattern.replace(re.escape('{' + name + '}'), '.+')
        if re.fullmatch(pattern, observed) is None:
            return False
    return True


def resolve_profile(run):
    """Return tri-state claims only when the stored profile matches this run."""
    profile = run.get('capability_profile')
    empty = dict(status='absent', categories={})
    if profile is None:
        return empty
    try:
        expected = {'schema_version', 'tool', 'version_sha256', 'argv_template', 'categories', 'profile_sha256'}
        if (not isinstance(profile, dict) or set(profile) != expected or profile['schema_version'] != 1 or
                digest({k: v for k, v in profile.items() if k != 'profile_sha256'}) != profile['profile_sha256']):
            return dict(empty, status='invalid')
        if (profile['tool'] != run.get('tool') or
                profile['version_sha256'] != digest(run.get('version')) or
                not _matches(profile['argv_template'], run.get('argv'))):
            return dict(empty, status='mismatch')
        claims = [dict(category=category, **claim) for category, claim in profile['categories'].items()]
        rebuilt = build_profile(profile['tool'], run['version'], profile['argv_template'], claims)
        if rebuilt != profile:
            return dict(empty, status='invalid')
        return dict(status='matched', categories={c: v['status'] for c, v in profile['categories'].items()})
    except (KeyError, TypeError, ValueError, AttributeError):
        return dict(empty, status='invalid')
