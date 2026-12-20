# CD4.7D — subscription traffic publishing candidate

> Superseded as an acceptance record by [CD4.7 consolidated acceptance](CD4.7-FINAL-ACCEPTANCE.md). This document describes the original phase and its instructions/limits.

This is an additive publisher for the already accepted CD4.7C meters on
GCP (managed pre6 Debian 12) and VMISS (legacy Debian 13). Both aliases in
FLEET-POLICY.json use the existing SSH keys. No reinstall of CD4.7C, engine
restart, package change, firewall change, quota enforcement, certificate
issuance change, subscription token change or provider usage import occurs.
Other VPSs are not included in the supplied policy.

## Install both publishers from the Mac (explicit consent)

Verify the outer SHA256SUMS and inner MANIFEST first; execute outside your Git
working tree.

```bash
umask 077
set -o pipefail
bash vpn-toolkit.sh --install-subscription-traffic --fleet-policy FLEET-POLICY.json --confirm-publish | tee CD4.7D-INSTALL.json
```

The dispatcher uses existing SSH aliases and strict known-host verification,
with noninteractive sudo on GCP. The remote bootstrap verifies the exact
installed CD4.7C source hashes before loading the working runtime. It adds two
new root-only modules without altering the five installed CD4.7C modules.
It also checks the sampler timer, explicit policy, recent ledger timestamp,
and existing reset archive records (without revealing private contents).

The publisher inspects the native nginx -T dump and expands static includes.
It recognizes precisely three exact, token-protected subscription locations in
one TLS server/config file matching the audited subscription port. It retains
all unrelated configuration bytes, including existing local add_header
directives. Where necessary, it copies the parent's effective add_header
directives to prevent standard Nginx header inheritance from being suppressed.
A recognized location-scoped static Subscription-Userinfo directive may be
replaced. Broad, duplicate, variable, always-on, shared-include or unrecognized
usage directives, nested location rules, incompatible header inheritance or
unverified configurations are refused. A file symlink can be used only if its
resolved target remains a trusted root-owned file under /etc/nginx.

Before modification, each explicit subscription hostname is probed over
127.0.0.1 using real HTTPS, the Debian CA bundle, SNI and hostname validation.
No TLS bypass, external DNS connection, token output or profile-body output.
Authorized GET/HEAD must succeed; wrong-token routes must refuse (403/404/444)
and must not expose usage headers. Root must not expose usage metadata.
Profile responses are measured privately. The probe may generate ordinary
Nginx access log entries, which can include the existing subscription token;
do not share those logs or the original Nginx backup.

The installer backs up the original configuration to the root-only directory
/var/lib/vpn-deploy-traffic/subscription-publisher, adds exactly three scoped
includes of the private usage-header.conf, validates nginx -T/-t, gracefully
reloads only nginx.service, and repeats the verified HTTPS probes. It compares
all profile bodies, status codes and unrelated response headers (volatile
Date/Age/Expires values are ignored, but their names/counts remain compared).
Core service master PIDs must remain unchanged. Effective loaded config
digests must match the original except the approved target and new include.
Caught failures attempt exact-owned-change rollback; concurrent or ambiguous
state is left for review rather than overwritten. A successful rollback
preserves a private recovery directory. Abrupt interruption is not proven
recovered: inspect the transaction journal before retrying.

For managed GCP, the existing certificate lock is honored if present; for
legacy VMISS or a managed layout without that lock, the publisher checks for
active acme.sh/certificates.py processes before modification/reload. That
legacy check is best-effort, not synchronization with external renewal jobs.
The publisher does not modify either renewal mechanism, and refuses loaded
configuration drift. A successful publisher installation is idempotent with
identical source and committed state; partial/unrecognized state is refused.

## Refresh and status

The newly installed vpn-traffic-publish.timer runs every five minutes. The
publisher reads the already sampled billing ledger (freshness limited to
180 seconds) under the existing meter lock; it changes only its own private
header snippet on recurring refresh, and reloads Nginx only if usage changed.
The refresh checks loaded config identity, verifies authorized/unauthorized
TLS responses and compares response bodies/headers before and after changes.
If a concurrent change, invalid TLS response or drift is found, it fails safely.
The existing CD4.7C sampling timer remains unchanged.

```bash
bash vpn-toolkit.sh --subscription-traffic-status --fleet-policy FLEET-POLICY.json
```

The status command checks actual live loopback HTTPS header reception for all
three profiles and configured names; it does not reload. `publication_current`
can be false between timer ticks because the one-minute meter samples more
frequently than the five-minute publisher. External/client reachability is
separate from verified loopback HTTPS.

Manual reset continues to use the original CD4.7C reset command; it archives
and rebases the local ledger without touching a provider's counters. The next
publication updates the header. To publish immediately, run:

```bash
bash vpn-toolkit.sh --publish-subscription-traffic --fleet-policy FLEET-POLICY.json --confirm-publish
```

Add `--target managed-vps` or `--target legacy-vps` to target a single server. The
old CD4.7C status/reset output field subscription_header_published remains
false because those commands themselves do not publish the header. Use the
CD4.7D subscription-specific status for authoritative publication information.

The emitted header is only `upload=BYTES; download=BYTES; total=BYTES`.
No fake subscription expiration or billing-reset date is published as expire;
the existing UTC/UTC+8 billing policies are unchanged. Display and refresh
behavior depends on the client. Refresh the existing Clash Verge and
Shadowrocket subscription profiles (not the individual nodes) to validate
public client behavior. URLs and profile bodies remain identical.

## Acceptance boundary

Native Nginx was unavailable in the isolated development workspace. Executed
fixture parsing, transaction/rollback mocks and a real local HTTPS fixture with
certificate-chain and hostname rejection, not an actual VPS nginx reload.
The live installation contains mandatory native checks on each VPS and may
stop if legacy or managed config cannot be recognized. Actual automatic
monthly rollover and external client display still require acceptance.
