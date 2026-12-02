"""Frozen pairwise evidence preferences trained on pre-2026 source operations."""
PAIR_MANIFEST = '25af97ea64bed28a8a8642c67bde806548349ec3f7628b81749a91a1cfdd64cc'
WEIGHTS = {
    "access_control": {
        "asset_operation": 0.99150589,
        "clock": -0.31506191,
        "member_call": 0.31506191,
        "ordered_comparison": -0.31506191
    },
    "denial_of_service": {
        "asset_operation": -0.22283441,
        "equality": -0.44611155,
        "indexed_read_or_write": -0.21703753,
        "length": 0.41352373,
        "logical": -0.56159099,
        "member_call": -0.22283441,
        "ordered_comparison": 0.66894596
    }
}
