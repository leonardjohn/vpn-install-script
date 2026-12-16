# CD2.2 Source Verification Report

**Release:** `0.1.0-pre10-phase-cd2.2`
**Status:** corrected source candidate; not approved for production or publication.
**Audit environment:** isolated Debian 13 x86_64 container, Python 3.13.

## Source identity and payload

The source was derived from the user-supplied 77-file archive whose SHA-256 was verified as:

`2578ff4069af5d828b6a5e2b338f3c39a4a8997e455614564e56add7715a7ec1`

The working copy corrects the Cloudflare API redirect behavior, token-file descriptor validation, transactional release identity, payload pin, and previous-release compatibility. The exact payload hashes are:

| Payload | SHA-256 |
|---|---|
| `certificates.py` | `5e634db0c66f0bfb2745da7dcc2c9e397f6f819e2d2dc29fdab0a40942917015` |
| `vpn_dns.py` | `2d0cf11e4f75135ecd8ef32c688d138d1a5f7fd763ec9d785ca885f9568fd071` |
| `vpn-dns` | `aec806111aea9ffd69af21a1e08618e50806edd24c1c773f25f3ea8cfc904780` |
| `vpnctl-info.py` | `8f033092c72a44eb3c4d2eb3e5cec3e8b70747bc08f6f1a297b5959220506de6` |

## Targeted regression results on this corrected source

| Suite | Result |
|---|---:|
| CD2.2 security | 9/9 PASS |
| Pre10 transactional upgrade | 22/22 PASS |
| DNS manager/profile | 24/24 PASS |
| Installer integration | 10/10 PASS |
| Certificates | 7/7 PASS |
| BBR | 11/11 PASS |
| Management upgrade | 9/9 PASS |
| Mihomo ML-KEM | 1/1 PASS |
| Network optimization | 4/4 PASS |
| **Total across nine suites** | **97/97 PASS** |

Additional checks:
- Python compilation of all scripts and Python tests: PASS.
- Bash syntax checks for installer, upgrade, BBR, DNS wrapper and shell tests: PASS.
- Bootstrap shell checks: 5/5 PASS.
- Installer metadata shell checks: 3/3 PASS.
- Pre8 targeted non-QR checks: six individual tests passed; the full pre8 suite did not complete in this environment.

## Incomplete checks and limitations

- `qrencode` and `zbarimg` are unavailable in this environment. QR-dependent pre8 tests cannot pass here, and the full `tests/run-tests.sh` runner was not run.
- The pre8 20-second REALITY deadline test did not complete in this environment's execution window. This is not counted as a pass.
- `tests/test-pre9-cli.sh` printed its RackNerd template check as passed but did not complete; it is not counted as a pass.
- `git diff --check` cannot be established from this extracted source snapshot because it is not a Git working tree.
- The previously reported 104/104 macOS result belongs to a different candidate-2 archive/source revision. It must not be attributed to this corrected source without a fresh run on the exact final package.
- Native Debian 12 regression: 107/107 Python tests passed on the pre-documentation Debian package SHA-256 `1acdf62efa970109467c3d335c7827719a4f0c2f46139dd6dae61dc95890fd52`. Native Oracle Linux 9.8 ARM64 fixture validation: 55/55 passed. A live Oracle upgrade remains unverified.
- Live Cloudflare DNS mutation, public DNS propagation, public ACME issuance/renewal, external VPN client traffic and production migration remain unverified.

## Upgrade compatibility

The manager now identifies as `0.1.0-pre10-phase-cd2.2`. It accepts only explicit previous CD2 and CD2.1 component metadata/hash sets, including the exact CD2.1 fresh-installer payload hash found in the supplied source. It preserves the original deployment version and uses a new release-specific transaction/backup namespace.

The source package preserves repository file modes (for example, 0644 Python source files and executable helper modes). The upgrader validates a per-file safe source-mode allowlist, then installs management payloads with the stricter target modes recorded in `FILES` (0600 for private Python helpers and 0700 for the DNS wrapper). Group/world-writable source payloads are rejected.

The migration remains management-only: it does not reinstall VPN engines, regenerate credentials, renew certificates, mutate DNS, alter firewall/qdisc/MTU/SSH settings, or restart services.

## Final package rebuild and artifact audit

The Debian 12 amd64 package (75 members) and Oracle Linux 9 aarch64 upgrade-only package (19 members) were rebuilt from this corrected source tree. Every packaged file was compared byte-for-byte and mode-for-mode against the source tree; both comparisons passed. All 19 files shared by the two packages are identical. ZIP CRC checks and duplicate-member checks passed.

The extracted Debian package was smoke-tested: pre10 upgrade 22/22, CD2.2 security 9/9 and DNS manager/profile 24/24 passed. The extracted Oracle package passed Python compilation, Bash syntax and upgrader `--help` checks. This is package smoke verification, not native Debian 12 or Oracle Linux 9 ARM64 host execution.

## Release decision

The release artifacts have been rebuilt and integrity-audited. They remain release candidates, not production-approved releases, because the full QR-dependent pre8 regression, the pre9 CLI shell test, native platform execution and live-service checks remain incomplete. Do not install on RackNerd or Oracle or publish until the remaining macOS regression and explicit release approval are complete.

CD2.2 Oracle redirect error-path correction (2026-12-15): HTTP error formatting now safely handles an HTTPError without a readable response stream. The redirect regression asserts the redirect handler returns None and only the original Cloudflare API request is issued. This preserves fail-closed redirect handling and does not replay the bearer token. Native Oracle Linux 9 validation remains required.


## Final source archive and artifact identity reconciliation — 2026-12-16

The user-supplied final source review archive SHA-256:
`d447144e87e63651e842c3cb42dffd998948073002840d9b960218a0684874cb`.

The corrected `scripts/vpn_dns.py` payload SHA-256 is
`2d0cf11e4f75135ecd8ef32c688d138d1a5f7fd763ec9d785ca885f9568fd071`. The value above matches the exact payload hash pinned by
`scripts/pre10-upgrade.py`. The previously printed value
`475fa83ce46cc778af7cd6e33ddcd9da3f39fd095ef0ede37e2ca0b1ed04a2c4` was stale documentation and did not match this source snapshot.

### Previously audited package identities

The user's post-restoration local audit reported:
- Debian 12 amd64 ZIP SHA-256: `1acdf62efa970109467c3d335c7827719a4f0c2f46139dd6dae61dc95890fd52`; 75/75 member bytes and modes matched.
- Oracle Linux 9 aarch64 upgrade-only ZIP SHA-256: `70f8c55ab65c9b40cde72e8fe18b0ff7667c49a1881a0ac32d08767dc2e0417b`; 19/19 member bytes and modes matched.

These hashes identify the audited ZIPs before this documentation reconciliation.
Because the documentation files are package members, rebuilding the ZIPs
after applying this overlay will change their package hashes. Regenerate
`SHA256SUMS-CD2.2.txt` from the rebuilt artifacts; do not reuse the two
pre-reconciliation ZIP hashes as the final release checksums.

### Evidence boundary

The corrected-source targeted suites remain 97/97 as listed above. In addition, the prior Debian 12 native regression run completed the full package runner with 107/107 Python tests and the pre8 and pre9 CLI checks passing on the pre-documentation Debian package SHA-256 `1acdf62efa970109467c3d335c7827719a4f0c2f46139dd6dae61dc95890fd52`. The native Oracle Linux 9.8 ARM64 validation kit passed 55/55 fixture tests; this was not a live upgrade. The 104/104 macOS candidate-2 run belongs to a different source revision and is not attributed to this corrected source. Re-run the full suite on the final rebuilt Debian artifact to bind the result to its new package hash.

The Oracle artifact remains upgrade-only. The user's Oracle Linux 9.8 ARM64
VPS has no existing `/etc/vpn-deploy` deployment; no production upgrade
should be attempted there. Native Oracle execution of this corrected CD2.2
package and live service behavior remain unverified.
