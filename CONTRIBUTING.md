# Contributing

Thanks for helping improve NetWatch. Keep changes defensive, transparent, and scoped to systems the user owns or is authorized to administer.

- Preserve the RFC1918 allowlist, `/24` maximum, fixed TCP port set, conservative rate limit, and loopback-only dashboard.
- Do not add stealth, evasion, exploit execution, credential collection, payload inspection, or live packet capture.
- Add focused tests for behavior changes; tests must not probe real networks.
- Run `python -m unittest discover -s tests -v` before submitting.
- Never include real PCAPs, scan results, IP inventories, credentials, or other private data in a pull request.
