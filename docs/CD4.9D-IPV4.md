# CD4.9D — Combined fresh IPv4-only deployment candidate

This extends CD4.9A/B/C with a second address mode. Existing VPSs,
credentials, source runtime hashes, billing ledgers and provider
firewall settings are not migrated. Native fresh-install acceptance
remains deferred at the operator's request.

| Platform | Domain / public ACME | IPv4 / private CA |
|---|---|---|
| Debian 12 AMD64 | Candidate | Candidate |
| Debian 13 AMD64 | Candidate | Candidate |
| Oracle Linux 9 ARM64 (9.x) | Candidate, narrow native firewall eligibility | Candidate, same restrictions |
| Other OS / architecture | Refused | Refused |

Read [the CD4.9C platform requirements](CD4.9C-ORACLE9.md) first.
An Oracle image with active or boot-enabled firewall management is
refused. Do not disable a firewall merely to pass this gate.
No fresh installation on existing production servers.

## What IPv4 mode means

- A public IPv4 owned/assigned to the VPS is the client connection
  address and HTTPS subscription identity; deployment needs no owned
  domain, Cloudflare token, ACME account or DNS record changes.
- REALITY uses a separately configured external DNS target on TCP 443
  and DNS SNI, never an IP SNI. The operator must select an appropriate
  authorized target; the precheck and core installer require a verified
  TLS 1.3 chain, hostname and HTTP/2 ALPN.
- The private CA signs a leaf with the public IP SAN; an optional DNS SAN
  may be supplied for VPN TLS protocols. Verification stays enabled.
  The subscription always uses the IP SAN.
- The original core manages certificates and renewal; the issuer key
  never needs to leave the VPS. Leaf renewal retains the same CA.
  The publisher checks the pinned CA PEM SHA-256 and the exact IP
  using an isolated SSL context with exactly one trust anchor. It
  refuses an unexpected CA change or additional trust roots.
- The local REALITY fallback is not installed in this mode. Its port
  reservation (9443 on Debian, 9000 on Oracle) must remain unused.
  IPv4 address mode does not disable host IPv6 networking.
- Counter-only metering measures the usual eight VPN protocol ports
  (not SSH, subscription, or fallback); quota bytes, billing reset day
  and timezone are explicit. Manual reset keeps the calendar unchanged
  and archives prior usage. No historical provider usage is imported
  and hard quota enforcement is not armed on these fresh installs.

## One-click workflow — on a future disposable VPS only

From the verified extracted source:

```bash
bash install-vpn.sh --platform-check
sudo bash install-vpn.sh --check
sudo bash install-vpn.sh
```

Select IPv4, enter your assigned public address and external REALITY
target, SNI, optional TLS certificate hostname, TCP policy and the
provider's billing quota/cycle. The check is non-installing; it
does make a verified TLS probe to the supplied external target.
The final interactive command requires typing INSTALL after review.

For a repeatable unattended installation, copy
`config/server-cd49d-ipv4.env.example` to a private regular
root-owned mode 0600 file outside the repository; replace its
documentation IP and example target/SNI. Oracle requires
`FALLBACK_PORT=9000` instead of 9443. Example billing inputs:

```bash
sudo bash install-vpn.sh --config /root/vpn-ipv4.env \
  --quota-bytes 1500000000000 --reset-day 20 --timezone Etc/GMT-8 --check
# Only on an eligible new VPS, after deliberate authorization:
sudo bash install-vpn.sh --config /root/vpn-ipv4.env \
  --quota-bytes 1500000000000 --reset-day 20 --timezone Etc/GMT-8 --confirm-install
```

These numbers illustrate 1500 decimal GB and midnight on the 20th
(UTC+8); substitute actual provider values. The example's documentation
IP is intentionally rejected until replaced. Keep independent SSH and
provider console access. Authorize required transport ports in your
existing provider/host firewall separately, not the reserved fallback.

## Client trust and verification

On the new VPS, the install report includes `private_ca_sha256`.
On successful installation:

```bash
sudo vpnctl health
sudo vpnctl traffic status
sudo vpnctl traffic publication-status
sudo vpn-sub export /root/vpn-ipv4-export
sudo sha256sum /root/vpn-ipv4-export/ipv4-ca.pem
```

The export is a **new** private directory and contains subscription URLs,
profiles and the public CA certificate. Transfer only the needed files
through an authenticated SSH channel using authorized access; keep the
credential-bearing files private. Match the SHA-256 of the exported
`ipv4-ca.pem` to the trusted installer report (on macOS use
`shasum -a 256 ipv4-ca.pem`).

Import that public CA into the client's appropriate trust mechanism,
preferably scoped to the intended app/connection. Never export
`ipv4-ca.key` or the leaf private key. Do not turn off TLS verification.
Validate the subscription HTTPS endpoint and each TLS-dependent protocol
in the actual client; some clients or operating systems may not support
custom trust anchors or the IP identity. If unsupported, use the domain
mode candidate instead; this is not a reason to bypass validation.
A changed CA or public IP requires separate reviewed reconfiguration;
this release does not automate CA rotation or IP migration.

The existing `vpnctl ports` helper still lists the reserved fallback
as if required and may return nonzero in IPv4 mode. That expected legacy
false negative is not a reason to open the fallback port. Use
`vpnctl health` and unified traffic status, plus the real listener and
client checks. All other existing management commands retain their
previous behavior. See [Command Reference](COMMAND-REFERENCE.md).

## Acceptance still required

All three platform/mode pairs in each column are candidates, not
production-certified. Test on disposable native VPSs: core installation,
pinned binaries, package/SELinux eligibility, live counter direction,
reboot persistence, timers, leaf renewal retaining CA, wrong token,
external client IP/chain verification, manual reset archives and rollback.
The core may remain installed if a later addon transaction fails;
inspect, do not rerun the fresh installer over existing state.
Fixture test command (ordinary user, not root):

```bash
bash tests/run-cd49d-tests.sh
```

The IPv4 tests intentionally use /usr/bin/python3 like the installed
publisher, with real isolated loopback certificate and token checks.
No fixture claims to be a live VPN, real provider billing API or public
client connection.
