# CD4.5.7D — Debian automatic display setup

Prerequisite: CD4.5.7C subscription header acceptance has passed. Operator
reported exact GET and HEAD usage header on all three token-protected endpoints
and no header on unauthenticated root/wrong token. All eight VPN nodes and
Shadowsocks UDP relay passed. Published sum 137,182,798 bytes (12,049,711 upload,
125,133,087 download) out of 7,000,000,000,000 bytes. Nginx master and VPN
engine PIDs, firewall and profile bodies unchanged.

This gate installs the exact five released systemd units and three source
modules, using the reviewed add-on installer, not a full VPN reinstall.
Sampling runs every five minutes at UTC five-minute boundaries; publication
runs hourly at minute 07 UTC. Both timers are persistent. Quota remains
disabled: absent policy, journal, block marker and engine gates checked.
No engine restarts, SSH/network or existing firewall changes, no Oracle action.
The two explicitly authorized oneshot services are started once to verify
actual execution, including a possible graceful Nginx reload; timers may
also fire during installation. A scheduled trigger must be audited separately.
The meter's boot/recreation behavior and monthly reset are not proved here.

Run from ordinary Mac account with pinned CD4.5 archive and reviewed previous
Debian live and header harnesses plus the preflight and meter pilot:

    bash tools/validation/run-traffic-debian-timer-pilot-mac.sh \
      debian-vps:root:eth0 7000000000000 /root/vpn-cd457c-EXAMPLE \
      sub.example.com reality.example.com

Generic example only; substitute real parameters locally. Optional
VPN_TRAFFIC_TIMER_ARCHIVE, VPN_TRAFFIC_TIMER_PREFLIGHT, VPN_TRAFFIC_TIMER_PILOT,
VPN_TRAFFIC_TIMER_LIVE, VPN_TRAFFIC_TIMER_HEADER, VPN_TRAFFIC_TIMER_HARNESS
environment variables specify verified files. Confirm:
ENABLE RACKNERD DISPLAY TIMERS.

Before installation the adapter verifies exact accepted ledger, native meter,
Nginx config, token-protected HTTPS, all protected hashes, renewal and month
windows, private directory/files and absence of quota/timer state. It saves
private evidence and keeps the original headerless backup. It checks every
installed module/unit against the pinned release and verifies root ownership,
modes, loaded paths, timer enablement and next trigger. After the actual
oneshots it verifies exact ledger deltas, published header range, complete
effective Nginx config except the three usage fields, unchanged subscriptions
and production PIDs, and absence of quota gates. Brief subscription service
impact is possible when Nginx reloads. A rollback may leave reviewed ledger
and last header intact; failures need private evidence review, not blind
installation retry. Scheduled native acceptance remains pending.
No host-specific secrets, token URLs, or private evidence included in Git.
