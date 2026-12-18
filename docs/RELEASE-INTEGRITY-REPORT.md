# Release integrity report — 0.1.0-pre10-phase-cd2.1

Audit recorded: 2026-12-14 10:12:10 UTC
Git HEAD at audit: `9a729e07ebcc472c7acfbfcba1348bcf8175a89c`
Git working tree: local changes present; this report records artifact integrity only.

## Verified packages

| Package | Files | SHA256 | ZIP CRC | Repository payload and mode comparison |
|---|---:|---|---|---|
| Debian 12 amd64 | 71/71 | `3bb1cd098d3b7393f5402c8897f78730dc2b7fa5bbd569076832ec942bba75d5` | PASS | PASS |
| Oracle Linux 9 ARM64 upgrade | 17/17 | `5fff17c75cb8a02d3a496379b3195ecf246b2ad6bb064f41e58150320706a032` | PASS | PASS |

## Scope and limitations

- Both ZIP files passed SHA256 and ZIP CRC checks.
- All archived members matched the corresponding repository payloads and Unix permission bits.
- Debian archive contains 71 files; Oracle ARM64 upgrade archive contains 17 files.
- `README-PRE10-PHASE-CD2.1.md` is intentionally not required in the 17-file Oracle upgrade archive; this preserves its original package scope.
- This is artifact-integrity evidence, not a fresh runtime regression, live Cloudflare DNS mutation, public DNS propagation, ACME issuance/renewal, or production migration test.
- The earlier user-reported 99-check macOS run remains historical evidence with no recorded exact source revision; it is not represented as a rerun of this release candidate.
- No Git commit, GitHub push, package rebuild, or VPS modification was performed by this evidence-recording step.

## Release disposition

Artifact integrity checks: PASS. Runtime/production verification remains bounded by the separate test reports. Human review and explicit approval are required before committing or publishing.

## CD3.3.8 source integration

See [CD3.3.8 verification](CD3.3.8-VERIFICATION.md) for exact archive identity, native fixture results and outstanding live acceptance. Historical checks above apply only to their documented releases.
