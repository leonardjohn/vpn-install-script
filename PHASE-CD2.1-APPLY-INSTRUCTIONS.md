# Phase C/D2.1 apply instructions

1. Back up the existing local Git working tree.
2. Verify `SHA256SUMS.txt` before extracting the repository overlay.
3. Extract `vpn-pre10-phase-cd2.1-repo-overlay.zip` to a temporary directory.
4. Copy its directory structure into the existing `~/git/vpn-install-script` repository, preserving unrelated changes.
5. Run `git diff --check` and `git status --short`. Do not reset, clean, commit, or push.
6. Run the native macOS regression suite after installing the required QR dependencies. Review all failures before considering a release commit.

The Debian package is for Debian 12 amd64 fresh installation or supported in-place management upgrade as documented. The Oracle Linux 9 aarch64 artifact is upgrade-only. No Oracle fresh installer is included.

The existing RackNerd host has not yet been advanced from component release `0.1.0-pre10-phase-cd2` to `0.1.0-pre10-phase-cd2.1`. The new upgrader has fixture coverage for the exact previously observed component metadata states, but a new production upgrade requires separate authorization.
