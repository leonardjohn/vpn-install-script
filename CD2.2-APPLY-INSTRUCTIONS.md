# Apply and verify CD2.2 source corrections

This release source is a corrected, isolated working copy derived from the user-supplied 77-file source snapshot. It is not yet approved for production.

## Before applying to a local repository

1. Back up the complete repository and retain the source snapshot SHA-256.
2. Review the complete source diff, especially `scripts/vpn_dns.py`, `scripts/pre10-upgrade.py`, `install.sh`, and the regression tests.
3. Preserve file modes when copying or extracting the source overlay.
4. Run `git diff --check` and verify `git ls-files -s scripts/vpnctl` reports executable mode `100755` after staging or adding the file.
5. Run the focused suites listed in `CD2.2-VERIFICATION-REPORT.md`.
6. Install `qrencode` and `zbarimg` and complete the QR-dependent pre8 regression on the target macOS development machine.
7. Rebuild both platform packages from the exact reconciled source tree and compare every archive member and Unix mode with that source.

## Upgrade compatibility

The transactional manager recognizes exact CD2 and CD2.1 component metadata/hash combinations and preserves the original deployment version. It does not reinstall Xray or sing-box, regenerate credentials, renew certificates, mutate DNS, alter firewall/qdisc/MTU/SSH settings, or restart services.

## Production restrictions

Do not run `upgrade.sh` on RackNerd or Oracle Linux until the final source/package audit has passed and the operator has explicitly approved the production change. Cloudflare live mutation, public DNS propagation, public ACME issuance/renewal, and external VPN traffic are outside the current test evidence.
