# CD3.3.8 verification and acceptance boundaries

Release: 0.1.0-pre10-phase-cd3.3.8 (2026-12-18).
Base Git commit: `7c37a8796cd3e365222d2fa2f51a6456dd2e9426`.

The verified candidate source ZIP SHA-256 is
`387d3f9a80163ddda568e0939cda83f1927f29b512235602d5368dd6895d90c9`.
Its 142 manifest entries passed verification. This Git integration retains
candidate runtime/test bytes, preserves existing Git executable modes and
historical tracked files, and curates documentation. The release ZIP is
unchanged. Packaging metadata, private operational evidence and raw logs
are not imported as new Git files.

## Native fixture regression

| Platform | Python | Shell suites | Exit status |
|---|---:|---:|---:|
| Oracle Linux 9.8 aarch64 (selected; no QR decoding) | 200/200 | 3/3 | 0 |
| Debian 12 amd64 (full; QR included) | 203/203 | 3/3 | 0 |

Both operator-reported runs verified the source ledger and unchanged
production service states. The tests executed unprivileged. DNS mutation
messages came from isolated fixtures. 403 successful Python executions
are across two environments, not 403 distinct cases.

Run on a verified source checkout, as an ordinary user:
- Oracle: `bash tests/run-oracle9-cd3-validation.sh`.
- Debian: `bash tests/run-tests.sh` (requires qrencode and zbarimg).

## Live evidence and remaining gates

A CD3.3.7 Oracle deployment passed certificate, DNS ownership, public HTTPS,
all eight client protocol and Shadowsocks UDP relay acceptance after manual
SELinux executable-label correction. The original installation did not
pass unattended startup acceptance. CD3.3.8 adds targeted policy-default
label correction and a four-sample startup/listener gate; these changes
passed fixture regression, not a new live installation.

CD3.3.8 native fresh install, injected live rollback, reboot persistence,
actual scheduled certificate renewal, and live management-upgrade acceptance
remain unverified. Existing packages, accounts and external issuance may
remain after rollback. Do not reinstall a working deployment merely to
exercise this candidate. See the [Oracle guide](ORACLE-LINUX-9-ARM64.md)
and [test report](../TEST-REPORT.md).

This is a development candidate, not a production-certified fresh installer.
