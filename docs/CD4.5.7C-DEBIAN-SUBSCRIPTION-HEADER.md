# CD4.5.7C — Debian subscription usage display publication

Prerequisite: CD4.5.7B live acceptance completed. Operator-reported evidence:
three HTTPS profiles, eight VPN nodes and Shadowsocks UDP relay passed.
Before/after aggregate VPN-port delta 356,076 bytes (139,222 upload, 216,854
download). Ledger 5,043,416 upload + 56,212,396 download = 61,255,812 bytes of
7,000,000,000,000 bytes; continuity preserved and no production service changes.
The ledger counts client-facing VPN-port traffic since initialization, not
provider billing or exclusively the isolated client test.

This gate first publishes a static sampled usage header, not scheduled updates.
The three canonical secret-token HTTPS aliases receive exactly one
Subscription-Userinfo header apiece; the subscription bodies/URLs stay unchanged.
No usage metadata is exposed at the unauthenticated root or wrong-token paths.
No quota, traffic timers, engine restart, firewall or Oracle changes are authorized.
Nginx is gracefully reloaded; the master and other production PIDs must stay
unchanged, though workers change and brief impact is possible.

Run on the ordinary Mac account with pinned archive, previous preflight,
meter pilot, Debian live adapter and the new header harness. Generic example
(replace all example deployment parameters with your own):

    bash tools/validation/run-traffic-debian-header-pilot-mac.sh \
      debian-vps:root:eth0 7000000000000 /root/vpn-cd457b-EXAMPLE \
      sub.example.com reality.example.com 203.0.113.10

Optional input paths: VPN_TRAFFIC_HEADER_ARCHIVE, VPN_TRAFFIC_HEADER_PREFLIGHT,
VPN_TRAFFIC_HEADER_PILOT, VPN_TRAFFIC_HEADER_LIVE, VPN_TRAFFIC_HEADER_HARNESS.
Confirm explicitly with PUBLISH RACKNERD USAGE HEADER.

The server gate checks exact live evidence, ledger identity and ownership,
private file modes, certificate lock and renewal/reset time windows, existing
headerless Nginx config and baseline, plus verified local HTTPS before mutation.
The exact original file and expected render are retained privately. Only the
released usage publisher may replace the Nginx file, with test/reload and a
guarded rollback attempt if local verification fails. Unknown foreign edits
are not overwritten. It verifies private headerless backup, permissions and
xattrs, complete effective configuration except the three added directives,
all protected hashes and service master PIDs. Each token-protected endpoint
must pass exact GET/HEAD metadata and unchanged body digest, and wrong-token
and root requests must return 404 without metadata. The Mac independently
verifies the public peer IP, TLS, exact headers, body hashes and isolated
VPN nodes. External client failure does not re-run publication; investigate
privately. No credentials, token URLs, private logs or recovery archives belong
in Git. Live Debian header acceptance remains pending until operator confirms it.
