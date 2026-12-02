"""Corroborate each source-bound repair witness against the existing review independently."""
import json

from contract_evidence.evidence.model.repair_corroboration import corroborate


def _witness_order(entry):
    witness = entry['witness']
    operation = witness['operation']
    consequence = witness['consequence']
    # Two distinct correction explanations can share the same source endpoints.
    return (operation['file'], operation['line'], consequence['file'], consequence['line'],
            json.dumps(witness, sort_keys=True, ensure_ascii=False))


def corroborate_witnesses(material, parsed, differential, attestations, working, diagnosis):
    """Return one compatible finding per family and every distinct corroborated witness."""
    snapshots = [source['snapshot'] for source in material['sources']]
    results = {}
    for family, witnesses in sorted(parsed['families'].items()):
        supported = []
        for witness in witnesses:
            report = dict(snapshots=snapshots, error=None, findings={family: witness})
            checked = corroborate(material, report, differential, attestations, working, diagnosis)
            if family in checked and checked[family] not in supported:
                supported.append(checked[family])
        if supported:
            supported.sort(key=_witness_order)
            results[family] = dict(supported[0], supported_witnesses=supported)
    return results
