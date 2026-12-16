# VPN Deployment Toolkit pre10 Phase C/D2.1 corrective maintenance

Release ID: `0.1.0-pre10-phase-cd2.1`

This is a follow-on corrective maintenance build to Phase C/D2. It incorporates the `vpn-dns` wrapper path-resolution correction verified on the RackNerd production host. It also advances the management component metadata to a distinct release ID while preserving the original deployment version.

## Main correction

The wrapper resolves its actual path using `readlink -f` before locating `vpn_dns.py`. This fixes invocation through the public `/usr/local/bin/vpn-dns` symlink. Corrected wrapper SHA-256: `aec806111aea9ffd69af21a1e08618e50806edd24c1c773f25f3ea8cfc904780`.

The upgrader accepts only exact prior Phase C/D2 component metadata sets using either the original wrapper hash or the verified RackNerd hotfix hash. It refuses other component states.

## Local repository overlay

Apply `vpn-pre10-phase-cd2.1-repo-overlay.zip` incrementally to the existing repository. Back up the working tree first, extract to a temporary directory, copy the included paths, and review `git diff --check` and `git status`. Do not commit or push as part of this delivery. The overlay includes the updated Multi-VPS DNS architecture document and its graphic.

## Existing RackNerd host

The user's RackNerd host is already running management release `0.1.0-pre10-phase-cd2` with the wrapper hotfix applied and component metadata updated to the hotfix hash. The follow-on `cd2.1` source supports a controlled transition from that exact state, but this `cd2.1` package has not yet been installed on RackNerd. Do not rerun the upgrader until a separate production authorization and preflight are completed.

## Verification boundary

See `TEST-REPORT.md`, `PRE10-VERIFICATION-REPORT.md`, and `RACKNERD-PRODUCTION-VERIFICATION.md`. This maintenance build's targeted suites total 74 passes. The network-optimization suite timed out, and the pre9 CLI regression was blocked by a non-executable mode in the extracted ZIP; neither is counted as passed. Native macOS rerun of this corrective build, native Oracle ARM64 execution, live Cloudflare mutation/propagation, public ACME issuance/renewal, and external client traffic remain outstanding.
