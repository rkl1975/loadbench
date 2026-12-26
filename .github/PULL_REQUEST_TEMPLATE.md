## Summary

- Briefly describe the change and why it is needed.
- Closes #<issue-number>

## Checklist

- [ ] `just test-fast` passes locally
- [ ] `KEEP_CACHE=1 just verify` passes (and `./scripts/bench.sh --keep-cache` if touching `Cargo.toml`, `Cargo.lock`, Cargo features, or `Dockerfile*`)
- [ ] Affected docs (`README.md`, `docs/`, `docs/site/`, `schemas/`) updated as needed
- [ ] Architectural, schema/wire, security-boundary, or release changes include an ADR in `docs/adr/`
- [ ] No real secrets, tokens, or keys added (synthetic test fixtures only)
- [ ] Any dependency changes include a refreshed `THIRD_PARTY_LICENSES.txt` (`python3 scripts/generate-third-party-licenses.py`)
