# CD4.7 consolidated live acceptance — 2026-12-20

This is an additive, operator-verified operational release for two specific
existing Debian amd64 layouts. It does not change the core deployment or
management component version. The published CD4.5 source base is commit
`1f9fffc56bc2c980e2a5abe252237d7cf2cb347f` (tree
`2543abd414e459135c6324529acfa3356b37ed20`). CD4.7D's accepted deployable
files remain unchanged in this consolidation.

## Scope and live acceptance evidence

Operator-supplied reports establish the following results, not an independent
remote audit by the package author.

| Gate | Managed pre6, Debian 12 x86_64 | Legacy manual, Debian 13 x86_64 |
|---|---|---|
| Initial live audit and preflight | Passed | Passed |
| Counter-only nft dry run and native installation | Passed | Passed |
| Unrelated stateless firewall rules unchanged; no global package changes | Reported | Reported |
| One-minute sampling active; meaningful upload/download | Passed | Passed |
| Manual reset zero, subsequent delta and next boundary preserved | Passed | Passed |
| Root-only reset archive contents | Verified by CD4.7D installer | Verified by CD4.7D installer |
| Three existing token-protected subscription profiles | Verified | Verified |
| Existing headers and response body checksums unchanged on installation | Verified | Verified |
| HTTPS hostname/chain and negative wrong-token checks | Passed (1 hostname) | Passed (2 hostnames) |
| Graceful Nginx reload; publisher timer active | Passed | Passed |
| Automatic publication advanced and live header verified | Passed | Passed |
| Bandwidth display after client subscription refresh | Operator confirmed | Operator confirmed |

Client display was confirmed for both VPSs; separate client-by-client/version
verification was not reported. No production usage quantities, private
hostnames, SSH aliases, subscription tokens, credentials or raw server JSON
are included in the public consolidation. The tested configured billing
models were first-of-month UTC and twentieth-of-month fixed UTC+8; these are
operator-selected accounting policies, not independently checked provider
billing boundaries. The actual automatic rollover has not yet occurred.

## How to operate

The umbrella entry point, original individual commands and installed CD4.7C/D
runtime bytes are preserved. Use a locally protected copy of
`config/fleet-policy.example.json` (not the illustrative values themselves):

```bash
bash vpn-toolkit.sh --prepare-traffic --fleet-policy /path/to/FLEET-POLICY.json
# For reviewed, eligible deployments ONLY; do not reinstall an accepted meter.
bash vpn-toolkit.sh --install-traffic --fleet-policy /path/to/FLEET-POLICY.json --confirm-install
bash vpn-toolkit.sh --install-subscription-traffic --fleet-policy /path/to/FLEET-POLICY.json --confirm-publish
bash vpn-toolkit.sh --traffic-status --fleet-policy /path/to/FLEET-POLICY.json
bash vpn-toolkit.sh --subscription-traffic-status --fleet-policy /path/to/FLEET-POLICY.json
```

Reset just one explicitly named target only when intended:

```bash
bash vpn-toolkit.sh --reset-traffic --fleet-policy /path/to/FLEET-POLICY.json --target managed-vps --confirm-reset
bash vpn-toolkit.sh --publish-subscription-traffic --fleet-policy /path/to/FLEET-POLICY.json --target managed-vps --confirm-publish
```

Local accounting is client-facing VPN transport bytes (including transport
overhead); it is not authenticated-user payload or provider billing. Manual
resets archive previous local totals and preserve the configured period
boundary, but can make local usage diverge from provider billing. Keep quota
enforcement disabled. Publication intentionally does not fabricate expiry.
A one-minute sampling timer may advance the ledger between five-minute
publication ticks; unequal current/published header values are expected then.
The original CD4.7C command does not publish and may report a false publication
flag; use CD4.7D subscription status for actual header verification.

## Remaining gates and maintenance

- No native fresh-install on this pair through the base `install.sh` is implied.
  This add-on targets exact reviewed existing layouts, refuses existing CD4.5
  state (no migration), refuses unrecognized/unsafe layouts, and does not
  change pre-existing Oracle Linux/RackNerd traffic and quota deployments.
- Actual automatic monthly rollover, reboot recovery, live rollback after a
  production failure, renewal during publisher operation, provider-side
  accounting parity, and full restore remain unproved. The earlier isolated
  tests exercised mocked failures and a real local TLS fixture, not native
  target rollback.
- The managed host honors the existing certificate lock. The legacy host only
  detects active renewal processes; that is not cross-process synchronization.
  It refuses configuration drift rather than rewriting unrecognized layouts.
- Private nftables/libnftables/libjansson packages are extracted from the
  existing authenticated APT sources without system-wide installation or
  package scripts; they need separate verified security-update maintenance.
- No raw tokens, profiles, credentials, actual fleet configuration, private
  backup or execution evidence belongs in Git. Keep them outside the source
  checkout. The public example uses fictional SSH aliases and sample quotas.
- The Git consolidation does not deploy, reset, republish or alter any
  existing server runtime. Treat any subsequent rollout as its own explicit
  consent and verification step.

## Regression verification

Selected audit/planning/billing/preparation/CD4.7C/CD4.7D and existing CD4.5
traffic fixture suites run via `bash tests/run-cd47-tests.sh` (179 selected on
the development Debian environment; check skipped tests on other platforms).
This is independent of the complete repository suite, which requires extra
tools and was not run in this isolated environment. See the release package's
verification report for the exact test evidence.
