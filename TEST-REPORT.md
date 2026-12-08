# Test report for v0.1.0-pre8.2

| Environment | Python executed | Passed | Failed | Skipped | Installer metadata |
|---|---:|---:|---:|---:|---|
| Debian 12.15 amd64 isolated userspace, Python 3.11.18, OpenSSL 3.0.22 | 17 | 17 | 0 | 0 | 3 passed |
| Debian 13 amd64, Python 3.12.16, OpenSSL 3.5.9 | 17 | 17 | 0 | 0 | 3 passed |
| macOS x86_64, Python 3.13.2, OpenSSL 4.1.0, qrencode 4.1.1, zbarimg 0.23.95 | 17 | 17 | 0 | 0 | 3 passed |

The Debian 12 run used extracted source and printed the explicit Git skip message. The Debian 13 run used a temporary Git working tree and passed `git diff --check`. A deliberate trailing-whitespace edit in that tree was detected and made the runner exit nonzero. No commits or tags were created.

## IPv4 certificate behavior

Pre8 intentionally changed `scripts/certificates.py` to keep the required public IPv4 address SAN and add a DNS SAN when `TLS_CERT_HOST` is configured. Verification requires the configured SANs to appear in the leaf and validates the certificate chain and IP identity. With `TLS_CERT_HOST` set, verification also checks that hostname with OpenSSL. The regression issues a leaf with both identities and rejects a different hostname. The certificate automation in pre8.2 is byte-identical to the pre8.1 and pre8 versions and retains this intentional change relative to pre7.

## Regression coverage

- The interactive subscription menu covers exit, URLs, links, terminal QR, PNG QR, and full export. URL assertions cover all three clients in domain and IPv4 modes. Tests check protocol QR payloads, both complete exports, private directory and file modes, and refusal to overwrite existing directories, regular files, or live and dangling symlinks.
- Both Debian runs used real qrencode 4.1.1 and zbarimg. Debian 12 used zbarimg 0.23.92 and Debian 13 used 0.23.93. Each run decoded 26 QR payloads across the menu and command-line tests, with zero Python skips. The runner requires both QR tools.
- The REALITY probe ran with only OpenSSL and Python on its test PATH. It accepted the trusted TLS 1.3 and HTTP/2 case, and rejected TLS 1.2-only, wrong hostname, untrusted chain, and incompatible or absent ALPN. A stalled endpoint exercised the production 20-second deadline.
- The pinned binary installer, binary lock file, network optimization, REALITY probe and subscription implementation match the pre8.1 baseline byte for byte. Interactive installation, certificate renewal and rollback fixtures also passed.

Run `bash tests/run-tests.sh` from the source directory with Python 3, OpenSSL, jq, qrencode and zbarimg. A live Debian 12 systemd deployment, live Cloudflare operations and client interoperability remain unverified.

## Native macOS pre8.2 regression verification

Environment:
- macOS x86_64
- Python 3.13.2
- OpenSSL 4.1.0
- qrencode 4.1.1
- zbarimg 0.23.95
- jq 1.7.1

Actual regression results:
- Certificate automation: 5/5 PASS
- Mihomo ML-KEM: 1/1 PASS
- Network optimization: 4/4 PASS
- Pre8 interactive installation and subscription management: 7/7 PASS
- Installer metadata regression: PASS
- Python syntax: 14 files PASS
- Git whitespace validation: PASS
- QR generation and decoding: PASS
- REALITY TLS 1.3 probe and 20-second deadline: PASS
- Protected component checksums: PASS

Total Python regression tests: 17
Passed: 17
Failed: 0
Skipped: 0

The complete regression suite passed on native macOS.
No Git commit or push was performed during testing.

Fresh Debian 12 VPS installation and live deployment acceptance
remain outstanding.
