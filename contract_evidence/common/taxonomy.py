"""Reviewed report subtypes; no source scanning or truth-based classification.

SmartBugs families are broader than SWC entries. This catalog lists possible
subtypes, not a rule for expanding a broad report into several candidates.
"""
from contract_evidence.common.schema import validate_labels

SMARTBUGS_FAMILIES = {
    'access_control': ('SWC-100', 'SWC-105', 'SWC-106', 'SWC-112',
                       'SWC-115', 'SWC-118', 'SWC-124'),
    'arithmetic': ('SWC-101',),
    'bad_randomness': ('SWC-120',),
    'denial_of_service': ('SWC-113', 'SWC-128'),
    'front_running': ('SWC-114',),
    'reentrancy': ('SWC-107',),
    'short_addresses': ('short_address',),
    'time_manipulation': ('SWC-116',),
    'unchecked_low_level_calls': ('SWC-104',),
}

# Local historical OTHER entries are an extension, not a tenth DASP family.
SMARTBUGS_LABELS = {
    'SWC-100': 'Function default visibility enabling unintended access',
    'SWC-101': 'Integer overflow and underflow',
    'SWC-104': 'Unchecked call return value',
    'SWC-105': 'Unprotected Ether withdrawal',
    'SWC-106': 'Unprotected SELFDESTRUCT instruction',
    'SWC-107': 'Reentrancy',
    'SWC-109': 'Uninitialized local storage pointer; not an uninitialized scalar state variable',
    'SWC-112': 'Delegatecall to an untrusted callee',
    'SWC-113': 'Denial of service with failed call',
    'SWC-114': 'Transaction order dependence',
    'SWC-115': 'Authorization through tx.origin',
    'SWC-116': 'Block values as a proxy for time',
    'SWC-118': 'Incorrect constructor name',
    'SWC-120': 'Weak randomness from chain attributes',
    'SWC-124': 'Write to arbitrary storage location',
    'SWC-128': 'Denial of service with block gas limit; not merely a gas optimization issue',
    'short_address': 'Short address / ABI input length issue (benchmark label, not an SWC ID)',
}

# This dataset policy is opt-in. In the historical SmartBugs author protocol,
# 105 and 128 encode parent families rather than independently audited SWCs.
# Reports keep their original category; this table is only a scoring projection.
SMARTBUGS_FAMILY_POLICY = 'smartbugs-elsa-families-v1'
SMARTBUGS_LEGACY_UNION_FAMILY_POLICY = 'smartbugs-elsa-legacy-union-v1'
SMARTBUGS_FAMILY_MAP = {
    subtype: family for family, subtypes in SMARTBUGS_FAMILIES.items() for subtype in subtypes
}
SMARTBUGS_FAMILY_MAP['benchmark_other'] = 'historical_other'


def family_policy_metadata(family_policy):
    """Return the fixed policy, never a mapping inferred from a record or truth."""
    if family_policy not in (SMARTBUGS_FAMILY_POLICY, SMARTBUGS_LEGACY_UNION_FAMILY_POLICY):
        raise ValueError('Unknown benchmark family policy')
    policy = dict(id=family_policy, dataset='SmartBugs-curated', version=1,
        category_to_family=dict(SMARTBUGS_FAMILY_MAP),
        historical_parent_encodings={'SWC-105': 'access_control', 'SWC-128': 'denial_of_service'},
        native_output_extensions={'benchmark_other': ['SWC-109', 'short_address']},
        legacy_other_policy='separate_mixed_historical_class',
        legacy_other_note='Mixed historical OTHER is not independently adjudicated short-address or storage truth.',
        short_address_policy='short_address maps only to short_addresses; no alias from benchmark_other or SWC-109.',
        unmapped_report_policy='Retain each registered unmapped category as a distinct unmapped:<category> error.',
        matching='Distinct family per contract; no assertion of a subtype or location match.',
        source='docs/smartbugs-taxonomy.md; audited author SmartBugs One-Shot prompts at revision 509c987')
    if family_policy == SMARTBUGS_LEGACY_UNION_FAMILY_POLICY:
        # Frozen labels.json explicitly defines this historical benchmark union.
        # It is a comparison projection, not a change to semantic SWC families
        # and not a record-dependent split of historical OTHER truth.
        policy['category_to_family'].update({'SWC-109': 'historical_other', 'short_address': 'historical_other'})
        policy.update(
            target_labels=['SWC-101', 'SWC-104', 'SWC-105', 'SWC-107', 'SWC-114',
                           'SWC-116', 'SWC-120', 'SWC-128', 'benchmark_other'],
            legacy_other_policy='explicit_storage_and_short_address_benchmark_union',
            legacy_other_members=['benchmark_other', 'SWC-109', 'short_address'],
            legacy_other_note='The frozen benchmark group is a union; a match does not identify its annotated subtype or location.',
            short_address_policy='For this historical benchmark policy only, native short_address projects to historical_other.',
            legacy_other_evidence=[
                'datasets/development143/labels.json: benchmark_other definition',
                'datasets/prepared-full-20261030/smartbugs_curated/labels.json: benchmark_other definition',
                'work/smartbugs-taxonomy-20261031/label-audit.json: reviewed original annotations',
                'docs/smartbugs-taxonomy.md: historical-label audit'])
    return policy


def expand_native_labels(labels, *, family_policy=None):
    """Admit real subtypes of selected families without generating findings.

    The input is an experiment's predeclared label scope, never record truth.
    This only expands the candidate/model vocabulary; source/tool evidence must
    still supply and support each individual candidate. Legacy callers are inert.
    """
    expanded = validate_labels(labels)
    if family_policy is None:
        return expanded
    family_policy_metadata(family_policy)
    if set(expanded) - set(SMARTBUGS_LABELS) - {'benchmark_other', 'no_target'}:
        raise ValueError('Family policy requires registered SmartBugs target labels')
    selected = {SMARTBUGS_FAMILY_MAP[label] for label in expanded if label in SMARTBUGS_FAMILY_MAP}
    for family, subtypes in SMARTBUGS_FAMILIES.items():
        if family in selected:
            for subtype in subtypes:
                expanded[subtype] = SMARTBUGS_LABELS[subtype]
    if 'benchmark_other' in expanded:
        expanded['benchmark_other'] = 'Historical mixed benchmark OTHER; no native subtype inferred'
        # The legacy normalizer otherwise substitutes benchmark_other for these
        # categories. Admit their real identities without claiming either is the
        # subtype of any particular historical OTHER annotation.
        for subtype in ('SWC-109', 'short_address'):
            expanded[subtype] = SMARTBUGS_LABELS[subtype]
    return expanded

# Mapping is semantic normalization only. Capability additionally requires an
# installed, registered/enabled rule and matching version/command provenance.
TOOL_CATEGORY_MAPS = {
    'slither': {
        'suicidal': 'SWC-106', 'controlled-delegatecall': 'SWC-112',
        'controlled-array-length': 'SWC-124',
        'reentrancy-eth': 'SWC-107', 'reentrancy-no-eth': 'SWC-107',
        'unchecked-lowlevel': 'SWC-104', 'unchecked-send': 'SWC-104',
        'arbitrary-send-eth': 'SWC-105', 'timestamp': 'SWC-116',
        'weak-prng': 'SWC-120', 'uninitialized-storage': 'SWC-109',
        'tx-origin': 'SWC-115',
    },
    'smartcheck': {
        'SOLIDITY_UNCHECKED_CALL': 'SWC-104', 'SOLIDITY_EXACT_TIME': 'SWC-116',
        'SOLIDITY_GAS_LIMIT_IN_LOOPS': 'SWC-128', 'SOLIDITY_TX_ORIGIN': 'SWC-115',
    },
    'mythril': {},  # Uses the tool's native SWC IDs.
}
