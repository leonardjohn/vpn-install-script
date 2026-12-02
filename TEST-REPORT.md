# v0.1.0-pre6 test report

Checks ran from the source-based release on 2 December 2026 in a Debian 13 execution environment. The deployment target is Debian 12 amd64 with systemd.

| Check | Result | Evidence |
|---|---|---|
| Binary installer preservation | Passed | Byte-for-byte comparisons of `scripts/install-pinned-binaries.sh` and `locks/binaries.env` against the supplied ZIP. |
| Existing release metadata regression | Passed | Compact JSON extraction and missing and duplicate release asset cases. |
| Shell syntax and CLI help | Passed | `bash -n` across shell scripts and `bash install.sh --help`. |
| Configuration and rendering | Passed offline | Both modes rendered eight server inbounds, eight Mihomo nodes, eight Shadowrocket URIs and five v2rayNG URIs. Tests covered REALITY SNI separation, profile verification settings and invalid config rejection. Xray key output was simulated. |
| Domain certificate validation | Passed locally | OpenSSL accepted a locally signed apex and wildcard SAN pair and rejected a leaf missing the wildcard. |
| IPv4 TLS identity and trust | Passed locally | A real TLS socket handshake accepted the trusted private CA and matching IP SAN, and rejected both a wrong IP and an untrusted CA. Chain validation also rejected a mismatched private key. |
| Renewal and rollback | Passed with mocked services | Fresh IPv4 leaf reused the CA, unchanged leaf avoided reload, failed sing-box restart restored the prior key pair and retried affected services, and a subsequent retry activated the replacement. |
| Timer schedule expression | Passed | `systemd-analyze calendar` parsed all four daily trigger hours. |

## Untested deployment paths

Live Cloudflare API validation and TXT writes, upstream acme.sh archive checksum and installation, Let's Encrypt issuance and scheduled renewal, and DNS propagation were untested. The fixture certificate tests exercise the same validation logic with a local trust root.

The Debian 12 root installer and recovery on a VPS, binary downloads and native Xray and sing-box config validation, real systemd service activation and rollback, Nginx HTTPS subscription delivery, external REALITY compatibility and client imports or traffic were untested. The source already had a historical RackNerd binary installation result. The metadata regression and byte comparison are the new evidence for that component. No VPS or GitHub repository was modified.

## Reproduce the offline checks

```bash
bash tests/test-installer-metadata.sh
python3 tests/test-certificates.py
find . -name '*.sh' -exec bash -n {} \;
systemd-analyze calendar '*-*-* 00,06,12,18:00:00'
```
