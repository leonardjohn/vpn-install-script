# Test report for v0.1.0-pre9.3 final corrective revision

## Corrected revision

| Test environment | Input | Python passed | Python failed | Python skipped | Shell suites passed |
|---|---|---:|---:|---:|---:|
| Debian 12.15 amd64 isolated userspace, Python 3.11 | Corrected source | 40/40 | 0 | 0 | 3/3 |
| Debian 13.7 amd64, Python 3.12 | Corrected source | 40/40 | 0 | 0 | 3/3 |
| Debian 12.15 amd64 isolated userspace, Python 3.11 | Extracted final ZIP with matching standalone bootstrap | 40/40 | 0 | 0 | 3/3 |
| Debian 13.7 amd64, Python 3.12 | Extracted final ZIP with matching standalone bootstrap | 40/40 | 0 | 0 | 3/3 |

All four runs used real qrencode and zbarimg. They covered mandatory QR round trips and existing subscription, certificate, REALITY TLS, pinned installer metadata, BBR, and bootstrap regressions.

The nine management-upgrade tests covered the pre9.2 filesystem layout, legacy and explicit version metadata, repeat execution, unsupported versions, unsafe paths, edited components, protected file preservation, failure after a partial replacement, journal commit failure, abrupt process exit and recovery, and refusal to overwrite changes during recovery. The upgraded CLI was exercised against a fake kernel for BBR enable, disable, status and restore, and against service fixtures for aggregate status and health. No tests changed the host kernel.

## Previous macOS runs of the original pre9.3 candidate

The following results were supplied by the operator. They predate the in-place management correction.

| Environment | Run | Python passed | Python skipped | Shell suites passed | Git whitespace check |
|---|---|---:|---:|---:|---|
| macOS 26.4.1 x86_64, Python 3.13.2, OpenSSL 4.1.0 | First | 31/31 | 0 | 3/3 | No result supplied |
| macOS 26.4.1 x86_64, Python 3.13.2, OpenSSL 4.1.0 | Second | 31/31 | 0 | 3/3 | Passed |

## Scope and remaining checks

Native macOS execution was unavailable in the original release preparation environment. Subsequent independent macOS verification passed, as documented below. Debian 12 ran in a chroot sharing the Debian 13 host kernel. Actual kernel changes, reboot persistence, live VPS installation or upgrade, production client traffic, and live certificate issuance or renewal were outside these runs. Abrupt termination was tested by exiting the fixture process after an atomic replacement. Physical power-loss recovery was not exercised.

The pinned binary installer and lock, certificate automation, REALITY probe, subscription renderer and VPN engine renderer were compared byte for byte with the baseline. The repo overlay was applied to a scratch baseline and compared with the corrected source. The standalone bootstrap was tested against the exact final installation archive.

## Independent macOS verification of corrected release

Environment:

- macOS 26.4.1 (25E253), Intel x86_64
- Python 3.13.2
- OpenSSL 4.1.0
- Real qrencode and zbarimg

| Test environment | Python passed | Failed | Skipped | Shell suites |
|---|---:|---:|---:|---|
| Corrected source overlay | 40/40 | 0 | 0 | 3 passed |
| Extracted installation ZIP | 40/40 | 0 | 0 | 3 passed |

Both runs passed all eleven BBR management tests, all nine
management upgrade tests, certificate tests, subscription and
QR tests, REALITY probe tests and existing network regression tests.

The corrected overlay was subsequently integrated into the local
Git repository. All 27 overlay files matched the archive and
git diff --check passed.

Combined corrected-release regression results:

- Debian 12: 80/80 Python test executions passed.
- Debian 13: 80/80 Python test executions passed.
- macOS: 80/80 Python test executions passed.
- Total: 240/240 Python test executions passed.
- Failed or skipped Python tests: zero.

The Debian results are from the release preparation environment.
The macOS results were independently executed by the operator.

Live VPS management upgrades, actual kernel BBR activation,
reboot persistence and physical power-loss recovery remain pending.
