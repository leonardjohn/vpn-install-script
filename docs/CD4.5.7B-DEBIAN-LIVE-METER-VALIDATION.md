# CD4.5.7B — Debian live meter acceptance

Prerequisite: CD4.5.7A accounting-only pilot completed. Operator-reported production
evidence on 2026-12-19 confirms 90,410 bytes (58,850 upload, 31,560 download),
a 7,000,000,000,000-byte allowance, zero discontinuities, a verified private
recovery archive, and unchanged production services, firewall, DNS and profiles.
This is subscription usage, not provider billing. Previous traffic is not reconstructed.

Run from an ordinary Mac account, using the original pinned CD4.5 archive, exact
preflight and meter pilot, and the new Debian live sample adapter. The wrapper
extracts the independently pinned client acceptance script and uses the existing
Clash Verge Mihomo executable, without modifying its profile or system proxy.

Example (replace generic paths/hostnames/IP with the operator's own values):

    bash tools/validation/run-traffic-debian-live-sample-mac.sh \
      debian-vps:root:eth0 7000000000000 /root/vpn-cd457a-EXAMPLE \
      sub.example.com reality.example.com 203.0.113.10

Set VPN_TRAFFIC_LIVE_ARCHIVE, VPN_TRAFFIC_LIVE_PREFLIGHT, VPN_TRAFFIC_LIVE_PILOT
and VPN_TRAFFIC_LIVE_HARNESS to the corresponding reviewed files if needed.
Explicit confirmation: TEST RACKNERD LIVE METER.

The before sample checks the original pilot evidence, exact meter ownership,
interface identity, production baseline, renewal/reset windows, and private
ledger modes. The client test verifies all three subscription bodies and eight
VPN protocols plus Shadowsocks UDP. After sample requires positive upload and
download, exact persisted native deltas, unchanged month/generation, and no
discontinuities. These are aggregate counter differences: ambient concurrent
VPN traffic may contribute and is not attributed exclusively to the test.
The accounting sampler only lists the existing table and advances the ledger.
It cannot initialize or recreate a missing table. No quota, header, timer,
new nftables table or service operation is permitted; Oracle is not touched.
Prior scheduled renewal checks are allowed, but a changed certificate,
service identity or protected file needs review rather than silently rebaselining.

Evidence is private locally and on the selected server; never commit logs,
host-specific parameters, token URLs or recovery archives. If a check fails,
retain evidence and stop; do not rerun initialization. Native RackNerd
live acceptance is pending until operator output confirms it.
