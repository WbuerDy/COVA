"""Maintain semantic links after intentional synthetic candidate cloning."""


def refresh_cloned_candidate_links(packet):
    """Test fixtures only: cloned questions retain their original group IDs."""
    for group in packet.get('semantic_alignment', {}).get('groups', []):
        group['candidate_ids'] = sorted(candidate['id'] for candidate in packet['candidates']
            if group['id'] in candidate.get('alignment_metadata', {}).get('group_ids', []))
    if 'coverage' in packet:
        packet['coverage']['target_candidate_count'] = len(packet['candidates'])
