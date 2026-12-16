# CD2.2 Test Report — corrected source snapshot

**Release:** `0.1.0-pre10-phase-cd2.2`
**Status:** release candidate; not production-approved.
**Environment:** isolated Debian 13 x86_64 container, Python 3.13.

## Corrected source regression

| Suite | Result |
|---|---:|
| CD2.2 security | 9/9 |
| Pre10 transactional upgrade | 22/22 |
| DNS manager/profile | 24/24 |
| Installer integration | 10/10 |
| Certificates | 7/7 |
| BBR | 11/11 |
| Management upgrade | 9/9 |
| Mihomo ML-KEM | 1/1 |
| Network optimization | 4/4 |
| **Total** | **97/97** |

All nine suites above passed when run individually against the corrected working copy.

Additional verification: Python compilation passed for all scripts and Python test files; Bash syntax passed for installer, upgrader, BBR manager, DNS wrapper and shell tests. Bootstrap shell checks passed 5/5. Installer metadata shell checks passed 3/3.

## Incomplete tests

- QR utilities `qrencode` and `zbarimg` are unavailable in the build environment. The full QR-dependent runner was not run. QR-dependent pre8 tests cannot pass without those tools.
- Six individually selected non-QR pre8 tests passed. The pre8 suite's 20-second REALITY deadline test did not complete in this execution environment and is not counted.
- The pre9 CLI shell test printed its RackNerd template-default check as passed but did not complete; it is not counted.
- Git whitespace validation is not claimed because the source snapshot is not a Git working tree.

## Historical candidate-2 macOS evidence — different source revision

The previously supplied macOS Intel candidate-2 run reported 104/104 Python tests and six shell checks. That evidence applies to the older candidate-2 package, not automatically to this corrected source snapshot. It must not be used as the test result for this source revision or the final rebuilt packages. A fresh full macOS run is required after the final package build.

## Not tested

Live Oracle Linux 9 ARM64 upgrade of an existing pre9 deployment; live Cloudflare API mutation; public DNS propagation; public ACME issuance/renewal; external VPN client traffic; production migration.


## Final package smoke and integrity checks

- Debian 12 amd64 archive: 75 members; ZIP CRC and duplicate-member checks passed; all member bytes and Unix modes match the corrected source tree. Extracted-package suites: pre10 upgrade 22/22, CD2.2 security 9/9, DNS/profile 24/24.
- Oracle Linux 9 aarch64 upgrade-only archive: 19 members; ZIP CRC and duplicate-member checks passed; all member bytes and Unix modes match the corrected source tree. Extracted-package Python compilation, Bash syntax and upgrader `--help` passed.
- Shared member content parity: 19/19 identical.
- These checks do not replace native Debian/Oracle host execution or live Cloudflare/ACME/production testing.

CD2.2 Oracle redirect error-path correction (2026-12-15): HTTP error formatting now safely handles an HTTPError without a readable response stream. The redirect regression asserts the redirect handler returns None and only the original Cloudflare API request is issued. This preserves fail-closed redirect handling and does not replay the bearer token. Native Oracle Linux 9 validation remains required.


## Source and package identity clarification — 2026-12-16

The final source review archive supplied for documentation reconciliation has
SHA-256 `d447144e87e63651e842c3cb42dffd998948073002840d9b960218a0684874cb`. The corrected `scripts/vpn_dns.py` payload
SHA-256 is `2d0cf11e4f75135ecd8ef32c688d138d1a5f7fd763ec9d785ca885f9568fd071`, matching the transactional upgrader's pin.

The user's post-restoration package/source audit previously reported:
- Debian ZIP `1acdf62efa970109467c3d335c7827719a4f0c2f46139dd6dae61dc95890fd52`: 75/75 content and mode matches.
- Oracle upgrade ZIP `70f8c55ab65c9b40cde72e8fe18b0ff7667c49a1881a0ac32d08767dc2e0417b`: 19/19 content and mode matches.

Those ZIP hashes predate this documentation overlay. Rebuild both packages
after applying the overlay and regenerate the checksum manifest. Do not
represent the pre-overlay package hashes as the final rebuilt package hashes.

The 97/97 targeted Python results above are the corrected-source isolated-container suites. Separately, the prior native Debian 12 package regression completed 107/107 Python tests, including pre8 10/10, and the pre9 CLI shell regression passed on the pre-documentation package SHA-256 `1acdf62efa970109467c3d335c7827719a4f0c2f46139dd6dae61dc95890fd52`. Native Oracle Linux 9.8 ARM64 fixture validation passed 55/55 (security 9/9, transactional upgrade 22/22, DNS 24/24); it did not execute a live upgrade. The earlier 104/104 macOS candidate-2 run belongs to a different source revision. Re-run the full suite on the final rebuilt Debian artifact to associate regression evidence with its new package hash.
