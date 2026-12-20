# CD4.5.3B — Isolated native traffic acceptance

This is an additive validation-only supplement for CD4.5 source tree
`fc824033f678c629a70c038e43e040979f4b8ab0`; the existing source ZIP remains
unchanged (SHA-256 `4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b`).
No installed management components are changed, and no commit or push is made.

## Evidence to date

- Operator-reported native fixture regressions: Oracle Linux 9.8 ARM64
  235/235 and Debian 12 AMD64 238/238, each with 35 CD4.5 tests and unchanged
  production service snapshots. Full Debian QR regression passed.
- Both native readiness probes report nft, ip, unshare, nsenter, Python,
  nginx, and systemctl, successful transient network namespace creation,
  absent existing traffic add-on, and active production services.
- Oracle has nftables 1.0.9 and active firewalld; Debian has nftables 1.0.6
  and no nftables table listed. These are operator-reported facts, not
  independent access to either server.
- Harness local checks: Python compilation, Bash syntax, archive pin and
  exact module extraction from CD4.5 ZIP, root guard, and nine unprivileged
  regression tests (including actual loopback TCP/UDP echo) passed.
- Native root network/mount namespace, nftables and Nginx execution have
  not been performed in the build workspace; nft/nginx unavailable and
  unshare denied. The native lab itself is **not yet certified**.

## Run from an ordinary macOS account

Download the standalone harness, Mac runner, checksum ledger and the
unchanged CD4.5 release ZIP into the same private working directory.
Verify the artifacts independently, then invoke:

```sh
bash CD4.5.3B-RUN-NATIVE.sh server-a:sudo server-b:root
```

The target format is explicitly SSH alias followed by either `:sudo`
(passwordless sudo to root required) or `:root` (root SSH account).
The runner stages the archive and harness, copies to a new private
root-owned staging directory, re-verifies both pins, and invokes Python
with isolated import settings. Output and checksums stay on the Mac.
Remote user-owned upload staging directories remain; root staging and
lab workspace are removed on normal exit. The runner does not manage
SSH keys, sudo configuration, packages, firewalld or host units.

In a verified source checkout the harness and wrapper are named
`tools/validation/traffic-native.py` and
`tools/validation/run-traffic-native-mac.sh`. The source wrapper accepts
`VPN_NATIVE_ARCHIVE`, `VPN_NATIVE_ARCHIVE_SHA256`,
`VPN_NATIVE_HARNESS` and `VPN_NATIVE_HARNESS_SHA256` for later reviewed
artifacts. Do not supply unreviewed digests. The test for the harness itself
is `python3 -B tools/validation/test-traffic-native-harness.py`.

## Native checks and boundaries

The operator's explicit run authorizes root-only **temporary** namespace and
veth creation; it does not authorize any production service operations.
The outer harness records host unit states/PIDs, stateless nftables rules
digest, interfaces, Nginx config digest and add-on path existence before
and after. It refuses an existing traffic add-on or inactive production
units. A baseline difference produces REVIEW, not an automatic restoration.

The worker checks both network and mount namespace identities against
its parent and PID 1, makes mount propagation private, mounts a private
sysfs view and creates a disconnected veth pair between two private
network namespaces. No physical device is moved, and neither test
namespace has a default route. The only test IPs are 198.18.0.1 and
198.18.0.2 in the isolated pair. The test uses synthetic config
defaults, payloads, credentials and local files, not a deployed VPN config.

- Exact release port_meter code creates/checks a real nft counter-only
  table in the namespace and reads actual byte counters.
- TCP ports 443, 8443, 2053, 8388, 8446, 8447 and UDP ports 8444,
  8445, 8388 are independently exercised in both directions.
- SSH, subscription, both previously used fallback ports, unrelated ports,
  ordinary upstream connections and loopback must not increment the meter.
- A simulated earlier firewall drop must still prevent a connection.
  This does not certify coexistence with all production firewall rules.
- Native samples are passed to the exact release ledger code; duplicate
  samples and removal/recreation of the table check accounting and
  discontinuity recovery. A foreign same-name table must not be adopted
  or deleted.
- A separate temporary Nginx process uses only explicit lab config,
  synthetic files and a locally generated one-day TLS certificate.
  Verified HTTPS must return the numeric header and the same fixture body
  for all three profile paths. Unauthorized requests must return 404
  without that header. The rendered alias path is deliberately changed
  to a private test directory; production publish/reload is not invoked.
- Pure quota threshold and UTC rollover/resume decisions are fed real
  sampled bytes with a synthetic calendar. Host time is not changed.
  No live quota gate, systemd engine service or production marker is touched.

All synthetic processes are bounded and run in a dedicated process group.
On completion or error, the harness attempts to terminate the group,
remove its temporary files and compare the original host baseline.
Mount namespaces are not full filesystem sandboxes; the root execution
uses only verified module bytes and explicitly private test paths.
Kernel modules can be loaded by the transient veth/nft/mount operations;
this is not an assertion that no kernel state changes at all.
A failure (including SELinux or mount permission denial) is a review
gate; do not disable SELinux, change firewalld, or rerun blindly.

## Still pending even if the isolated lab passes

IPv6 native samples, actual production Nginx publication and label
preservation, firewalld reload coexistence, live quota stop/start and reboot,
real monthly recovery, GUI display and production opt-in/retirement.
Actual per-user authenticated payload accounting is not implemented:
the feature meters client-facing transport packets and can count failed
connection attempts; sampled quota enforcement is not a hard byte cap.
