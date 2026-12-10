# VPN Deployment Toolkit v0.1.0-pre9.3

Fresh-install toolkit for Debian 12 amd64 with systemd. The pre9.2 release improves the RackNerd installation path: when run as root on the established RackNerd host and the retained Cloudflare token file passes strict ownership, permission and format checks, it applies the known `btphost.com` hostnames and RackNerd port profile automatically. It does not ask for the DNS zone, hostnames, REALITY SNI, ACME email or ACME archive checksum. The ACME archive digest is pinned in code and verified automatically.

## Install from the verified download

Download the release ZIP, standalone bootstrap and checksum manifest. Verify the downloads before invoking the bootstrap. A complete set can be checked with `sha256sum -c SHA256SUMS.txt` or `shasum -a 256 -c SHA256SUMS.txt` on macOS.

```bash
bash bootstrap.sh --archive vpn-install-script-v0.1.0-pre9.3.zip --verify-only
sudo bash bootstrap.sh --archive vpn-install-script-v0.1.0-pre9.3.zip
```

The bootstrap verifies its pinned SHA-256 and checks archive paths and entry types before installation. The installation ZIP is distributed separately from the bootstrap that pins its digest. The repo overlay contains changed and new paths relative to the supplied pre9.2 source, with paths relative to the repository root. The local archive workflow is available for this unpublished package.

## TCP congestion control

| Fresh-install option | Effect |
|---|---|
| Omitted or `default` | Enables persistent BBR when the kernel and host configuration allow it. On conflict, unavailable BBR or a successfully rolled-back failure, the installer warns and preserves the prior policy. |
| `auto` | Preserves the OS policy without attempting BBR or writing TCP settings. |
| `bbr` | Requires BBR. Conflicts or failures stop installation. |
| `cubic` | Requires CUBIC. Conflicts or failures stop installation. |

```bash
sudo vpnctl bbr status
sudo vpnctl bbr enable
sudo vpnctl bbr disable
sudo vpnctl bbr restore
sudo vpnctl version
```

`disable` selects persistent CUBIC. `restore` reinstates the original runtime algorithm saved before the first managed change and removes the toolkit's BBR policy files. Repeating an already-applied policy leaves its configuration and backup intact. `vpnctl status` and `vpnctl health` report the live algorithm, toolkit policy and policy drift. This manages Linux TCP congestion control. TUIC's existing protocol-specific configuration is independent.

### Upgrade management tools on a verified pre9.2 deployment

Verify the updater against the distributed manifest, then run:

```bash
sudo bash vpn-bbr-update.sh upgrade
sudo vpnctl version
sudo vpnctl bbr status
```

The upgrade replaces only `bbr.py`, `vpnctl-info.py`, and `vpnctl` in the installed scripts directory. It keeps the existing global launcher symlink and original deployment metadata. Version reporting shows the management release separately. The pre9.2 installer wrote `0.1.0-pre9` in its original deployment record. The upgrader accepts that legacy value only with the expected pre9.2 installed component fingerprints. An unmodified original pre9.3 candidate can also be updated. Unsupported metadata, unexpected paths, or modified components cause the upgrade to stop.

The updater journals the original management files before the first replacement. A successful upgrade keeps the private backup in `/etc/vpn-deploy/management-upgrade/previous.json`. On an interrupted upgrade, rerun the same verified command. It checks for competing edits, restores the original files from the pending journal, and retries. It preserves any conflicting file and leaves the journal available for recovery.

The upgrade does not change the TCP policy or invoke service, installer or certificate commands. To make a separate TCP policy change, use `vpnctl bbr` or the standalone updater's `status`, `enable`, `disable`, and `restore` actions. Existing sysctl rules for TCP congestion control, including legacy toolkit rules, are treated as conflicts and preserved.

The manager checks the kernel's registered algorithms and tries to load the requested module if needed. Persistent files are `/etc/sysctl.d/99-vpn-bbr.conf` and, for BBR, `/etc/modules-load.d/vpn-bbr.conf`. The original runtime algorithm is stored in a private mode-0600 record under the mode-0700 `/etc/vpn-deploy/bbr` directory. Failed changes attempt to restore the previous runtime algorithm and managed files. A rollback failure retains the backup and reports the error. Restoration leaves loaded kernel modules in memory. Queue disciplines, MTU, firewall, SSH, and other sysctl keys are outside the manager's write scope.

## Set up the deployment

Verify the ZIP against the accompanying SHA256SUMS.txt before extracting it. On a Mac, run `shasum -a 256 -c SHA256SUMS.txt` with the ZIP and accompanying files in the same directory. Extract the verified archive on a fresh Debian 12 amd64 VPS with systemd.

| Setting | Domain mode | IPv4-only mode |
|---|---|---|
| Example | `config/server.env.example` | `config/server-ipv4.env.example` |
| Connection address | `SERVER_ADDRESS` is a DNS-only hostname pointing to your VPS | `SERVER_ADDRESS` is the VPS public IPv4 |
| TLS identity | `TLS_CERT_HOST` and `SUBSCRIPTION_HOST` are covered by the apex or wildcard SAN | The leaf includes the exact IPv4 SAN and, optionally, the DNS SAN in `TLS_CERT_HOST` |
| Certificate issuer | Let's Encrypt with Cloudflare DNS-01 | A deployment-specific private CA |
| REALITY | Set `REALITY_SNI` to a DNS name. Use the loopback fallback with a covered SNI, or choose a separate external target | Set a DNS hostname for `REALITY_SNI` and an external `REALITY_TARGET=hostname:port` |
| Renewal | acme.sh checks renewal eligibility four times daily | A new 90-day leaf is issued below 30 days remaining, with the same root CA |

External REALITY targets must pass verified TLS 1.3 with HTTP/2 for the configured SNI. Choose a target you are allowed to use and exercise it with each client. The domain-mode loopback fallback uses Nginx and the issued wildcard certificate.

For domain mode, create matching DNS-only records for the connection and subscription hostnames. `ACME_SHA256` is pinned in the certificate automation code and verified automatically; operators never enter it. `ACME_EMAIL` is optional. Configure the existing root-owned mode-0600 `/root/.secrets/cloudflare/acme.env` or set `CF_TOKEN_FILE` to another protected path. Its plain-data format is `CF_Token=YOUR_TOKEN`. Scope the active token to the Cloudflare zone with Zone Read and DNS Edit. Token and zone access are checked before issuance, and DNS write access is exercised when acme.sh creates the TXT challenge records.

For IPv4-only mode, distribute the public `/etc/vpn-deploy/ipv4-ca.pem` over an authenticated channel and configure client trust before importing the profiles. The private CA key is retained on the server for unattended renewal. Use a client that supports custom CA trust and IP SAN verification. Some clients may require platform-level trust configuration or may lack this capability. Always keep server certificate verification enabled.

Run on a fresh Debian 12 amd64 VPS with systemd. Take a provider snapshot first. Check the example ports before installing. For custom ports, use a config file. Open the selected ports in your provider and host firewall as appropriate. The example ports differ from the VMISS production settings. TCP is used for REALITY, XHTTP, AnyTLS, Trojan, VMess and HTTPS subscriptions. Hysteria2 and TUIC use UDP. Shadowsocks uses both.

For other VPS hosts, run the local installer from a terminal for guided configuration. Domain mode uses the protected Cloudflare token file; the ACME archive checksum is built in and never requested. IPv4 mode uses the public IPv4 address for HTTPS subscriptions. Its optional TLS hostname applies to the VPN protocol clients, while the subscription URL authenticates the IPv4 SAN. The public private-CA certificate still needs to be trusted by the relevant clients.

For unattended installation, copy the selected example to a private `server.env` and edit its plain `KEY=value` entries.

```bash
sudo bash install.sh --config /path/to/server.env
```

The Mihomo REALITY node includes `reality-opts.support-x25519mlkem768: true` and `client-fingerprint: chrome`, matching the tested Clash Verge v2.5.10 / Mihomo v1.19.34 compatibility configuration. The option is generated automatically; no manual profile edit is required. The installer generates credentials, certificate files, eight VPN inbounds, the three token-protected subscription files and a persistent systemd renewal timer. Each deployment uses a single connection address and produces eight Mihomo entries, eight Shadowrocket entries and five v2rayNG entries. Access the profiles at `https://SUBSCRIPTION_HOST:SUBSCRIPTION_PORT/TOKEN/PROFILE` in domain mode or use the configured public IP in IPv4-only mode. Profile names are `mihomo.yaml`, `shadowrocket.txt` and `v2rayng.txt`. The token is the `subscription_token` field in the root-only `/etc/vpn-deploy/secrets/credentials.json`. Treat the URL and profiles as credentials.

## Manage the deployment with vpnctl (pre9)

The installer now installs a root-owned operational CLI at `/usr/local/bin/vpnctl` and its implementation under `/etc/vpn-deploy/scripts/`. Use:

```bash
sudo vpnctl status
sudo vpnctl health
sudo vpnctl logs xray 100
sudo vpnctl restart sing-box
sudo vpnctl config-test
sudo vpnctl renew
sudo vpnctl subscriptions urls
sudo vpnctl credentials
sudo vpnctl config
sudo vpnctl ports
```

`health` checks service activity, Xray and sing-box configuration validity, Nginx syntax, and listeners. The credential/config inspection helper also verifies that the deployment state and secrets directories are real directories owned by the privileged account with exact 0711/0700 modes, and that sensitive files are regular, privileged-account-owned files with exact 0600 permissions; it refuses symlinks. `restart` accepts only Xray, sing-box, or Nginx. `credentials` is an explicit privileged action that displays client-facing UUIDs/passwords, the REALITY short ID and REALITY public key. It deliberately never displays the REALITY private key, subscription access token or Cloudflare API token. Treat its terminal output as sensitive and do not paste it into tickets or public chats. `config` prints an allowlisted server configuration and port summary; it does not print token-file paths or secret values. `ports` compares configured TCP/UDP ports with the host's current listening sockets; a listener does not prove that the provider firewall allows external traffic. `vpnctl` intentionally has no destructive replace or uninstall command. Ordinary `status`, `health`, `logs` and `config` output do not disclose client credentials.

## Manage subscriptions

```bash
sudo vpn-sub
sudo vpn-sub urls
sudo vpn-sub links
sudo vpn-sub links reality
sudo vpn-sub qr mihomo
sudo vpn-sub png reality /root/reality-qr
sudo vpn-sub export --qr /root/vpn-client-export
```

The command reads the deployed credentials and configuration. `urls` prints the three HTTPS endpoints. `links` prints all eight individual protocol links or the selected protocol. The QR selectors are `mihomo`, `shadowrocket`, `v2rayng`, `reality`, `xhttp`, `anytls`, `hysteria2`, `tuic`, `shadowsocks`, `trojan`, and `vmess`. Each QR encodes the selected URL or URI verbatim. QR generation runs locally. Actual QR import behavior depends on the client.

Both export commands require a new directory under a parent directory owned by the invoking account and writable only by its owner. Directories use mode 0700 and exported files use mode 0600. `export` includes all three profiles, the subscription URLs and the public IPv4 CA certificate where applicable. `--qr` adds eleven PNGs. The files, URLs, links and QR codes grant access to the deployment. Share them only over an authenticated private channel.

## Verify an installation

- Check `systemctl is-active xray sing-box nginx vpn-cert-renew.timer` and confirm the expected TCP and UDP listeners.
- Run `sudo systemctl start vpn-cert-renew.service` and inspect `sudo journalctl -u vpn-cert-renew.service -n 60`. A run before the certificate is due exercises the timer's command path.
- Check HTTPS from a separate machine with the expected hostname or IP. For IPv4 mode use `curl --cacert ipv4-ca.pem` and confirm the same endpoint fails from an environment where the private CA is absent. Confirm the correct token returns the profile and a wrong token returns 404.
- Import the profiles on the actual clients, test all supported protocols and verify server trust and identity failures. Exercise a due renewal and forced service failure on a disposable host before production use.

## Rollback scope

A candidate certificate must pass chain, lifetime, SAN and key matching checks before activation. The installer publishes each pair through one atomic symlink change. On a reload or restart failure it restores the previous certificate pair and attempts to recover affected services. A failed first install removes toolkit configuration, units and certificates and restores the Debian default Nginx site link. APT package changes, service accounts, previously installed binaries and successfully downloaded pinned binaries are retained. Restore the provider snapshot for a full host rollback or interrupted installation recovery. Existing configured deployments are refused. The installer leaves SSH and firewall configuration alone.

## Pre9 release notes and test status

Pre9 adds the `vpnctl` operational CLI; pre9.2 adds the one-command remote bootstrap and automatic RackNerd configuration. See `CHANGELOG.md` and `TEST-REPORT.md` for exact scope and test limitations. The full regression runner still requires both `qrencode` and `zbarimg`; do not interpret the passing local regression suite as a production deployment certification.


## RackNerd legacy port preset

The interactive domain-mode and IPv4-mode templates retain the existing RackNerd port layout: VLESS REALITY 443/TCP, VLESS XHTTP 8443/TCP, AnyTLS 2053/TCP, Hysteria2 8444/UDP, TUIC 8445/UDP, Shadowsocks 8388/TCP+UDP, Trojan 8446/TCP, VMess WebSocket 8447/TCP, HTTPS subscriptions 8448/TCP, and the local-only REALITY fallback 127.0.0.1:9443. The templates use these values as interactive defaults; the installer still validates port availability before changing the host.

## v0.1.0-pre9.2: one-command RackNerd deployment

On the previously configured RackNerd host (`racknerd-82e5e47`), when `/root/.secrets/cloudflare/acme.env` is a root-owned mode-0600 regular file containing a valid `CF_Token`, the installer selects the established `btphost.com` RackNerd profile automatically. It uses the existing RackNerd hostname and port preset, and does not ask for the zone, connection hostname, TLS hostname, subscription hostname, REALITY SNI, or ACME archive checksum. ACME email is optional. Token validity and zone access are still checked against the Cloudflare API before DNS-01 issuance.

For other VPS hosts, the guided configuration remains available. Use the local pre9.3 archive and the verified bootstrap for the guided workflow.
