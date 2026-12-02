"""Compatibility filename for the single independent-method command line."""
from contract_evidence.__main__ import main

if __name__ == '__main__':
    raise SystemExit(main())
