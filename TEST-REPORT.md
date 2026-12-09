# VPN Deployment Toolkit v0.1.0-pre9.2 test report

## Source and scope

Based on the supplied pre9.1 source package. This candidate pins the acme.sh 3.1.7 source archive digest in `scripts/certificates.py`, makes ACME email optional, and adds a non-interactive RackNerd preset guarded by host identity plus strict Cloudflare token-file checks. The remote bootstrap downloads the matching pre9.2 payload and verifies its SHA-256 before safe extraction. Existing Xray/sing-box pins, protocol configuration, subscription generation, `vpnctl`, TLS verification and rollback logic are retained.

## ACME artifact integrity

The pinned acme.sh 3.1.7 tag archive SHA-256 is `1b674f31aab8844e0ed770d4a5907a777d259f58b476c5f9334cc846832081e7`. Fossies lists this digest for the acme.sh 3.1.7 source archive, and upstream publishes 3.1.7 as a maintainer-signed release tag. The installer downloads the GitHub tag archive and rejects any byte mismatch. Operators no longer provide or type a digest.

## Candidate regression coverage

- Python and Bash syntax checks.
- Existing certificate chain, SAN, key-match, renewal and rollback tests.
- Existing Mihomo ML-KEM and network optimization tests.
- Existing subscription, QR, permissions, symlink and collision tests (require `qrencode` and `zbarimg`).
- New regression for the built-in ACME digest and removal of the manual config field.
- New regression for non-interactive RackNerd preset selection, established hostnames and port defaults, with Cloudflare token-file validation mocked at the unit boundary.
- Existing remote bootstrap fixture tests for checksum mismatch, path traversal, symlink rejection and safe extraction.

## Test results

### Passed in this build environment

- `tests/test-certificates.py`: 5/5 passed.
- `tests/test-mihomo-mlkem.py`: 1/1 passed.
- `tests/test-network-optimization.py`: 4/4 passed.
- Targeted pre8 regression methods: ACME pin/no-config-field, interactive configuration, IPv4 certificate identity, RackNerd preset auto-selection, token-file symlink/permission rejection, and subscription URL/credential preservation passed.
- REALITY 20-second deadline regression: passed separately.
- `tests/test-installer-metadata.sh`: passed.
- `tests/test-pre9-cli.sh`: passed.
- `tests/test-bootstrap.sh`: passed for download digest verification, safe extraction, mismatch rejection, path traversal rejection and symlink rejection.
- Bash syntax and Python compilation checks: passed.

### Not run / environment limitations

- `tests/run-tests.sh` stopped at its required dependency gate because `qrencode` is not installed. `zbarimg` is also unavailable. The QR generation/decode and complete export tests are therefore not certified in this environment.
- The full `tests/test-pre8.py` suite was not run as a single complete suite because those QR utilities are mandatory. Only the listed targeted methods were run.
- No live Cloudflare API request, public DNS-01 challenge, certificate issuance, or production ACME archive download was performed during local testing.
- No live Debian 12 RackNerd installation was performed during this build. The auto-preset test uses a mocked token-file validity boundary; it does not replace live host verification.
- No real-client end-to-end protocol test, provider firewall test, or forced interrupted-install recovery test was run.

## Not yet certified

- Live DNS-01 issuance and certificate deployment against the user's Cloudflare zone.
- End-to-end installation on the user's RackNerd VPS using the one-command bootstrap.
- Real client connectivity tests for all protocols.
- Provider firewall verification and interrupted-install recovery on a disposable VPS.


## Final local verification — 2026-12-09

The maintainer executed the regression suite on macOS Intel
with Python 3, qrencode and zbarimg available.

- Full source regression suite: PASS, exit code 0.
- Python syntax: 15 files passed.
- Certificate automation: 5/5 passed.
- Mihomo ML-KEM: 1/1 passed.
- Network optimization: 4/4 passed.
- Pre8 regression: 10/10 passed.
- Bootstrap security regression: all five checks passed.
- Installer metadata regression: PASS.
- vpnctl CLI regression: PASS.
- Source and isolated installation-payload test modes: PASS.

The installation ZIP intentionally excludes bootstrap.sh to
avoid a circular checksum dependency. Bootstrap-specific
tests explicitly skip when the standalone bootstrap is absent.
All applicable certificate, network, QR and vpnctl tests remain
mandatory.

The local tests do not establish successful public ACME
issuance, live DNS challenge completion, systemd deployment,
or end-to-end VPN connectivity on RackNerd.
