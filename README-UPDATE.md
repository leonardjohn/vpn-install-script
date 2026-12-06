# v0.1.0-pre7

Base commit: `024ff3bdcad80f39707d9afc45b7ca3ca0f29fd1`.

Optional `TCP_CONGESTION_CONTROL=auto|bbr|cubic` (default auto, no changes). Explicit modes refuse existing dedicated files or detected conflicting sysctl settings; this is a fresh-install feature, not an in-place upgrade. BBR loads tcp_bbr and persists module loading; explicit modes persist sysctl. Original runtime algorithm is saved in `/etc/vpn-deploy/network-backup` and restored on ordinary installer failure. Kernel modules may remain loaded. No queue, MTU, buffer or firewall changes. No reboot. Existing deployments are refused. Live pre7 installation and reboot are pending.

# VPN Deployment Toolkit v0.1.0-pre6.2

This preview integrates certificate issuance and renewal with a fresh Debian 12 amd64 deployment. RackNerd can reuse the previously installed Xray 26.10.31 and sing-box 1.14.4 executables when both are at their pinned paths and report the pinned versions. The original pinned installer runs when both binaries are absent. See [TEST-REPORT.md](TEST-REPORT.md) for the scope of local verification.

## Set up the deployment

Verify the ZIP against the accompanying SHA256SUMS.txt before extracting it. On a Mac, run `shasum -a 256 -c SHA256SUMS.txt` with all five downloads in the same directory. Copy the chosen example to a private `server.env` and edit it as plain `KEY=value` data.

| Setting | Domain mode | IPv4-only mode |
|---|---|---|
| Example | `config/server.env.example` | `config/server-ipv4.env.example` |
| Connection address | `SERVER_ADDRESS` is a DNS-only hostname pointing to your VPS | `SERVER_ADDRESS` is the VPS public IPv4 |
| TLS identity | `TLS_CERT_HOST` and `SUBSCRIPTION_HOST` are covered by the apex or wildcard SAN | The leaf includes the exact IPv4 SAN |
| Certificate issuer | Let's Encrypt with Cloudflare DNS-01 | A deployment-specific private CA |
| REALITY | Set `REALITY_SNI` to a DNS name. Use the loopback fallback with a covered SNI, or choose a separate external target | Set a DNS hostname for `REALITY_SNI` and an external `REALITY_TARGET=hostname:port` |
| Renewal | acme.sh checks renewal eligibility four times daily | A new 90-day leaf is issued below 30 days remaining, with the same root CA |

External REALITY targets must pass verified TLS 1.3 with HTTP/2 for the configured SNI. Choose a target you are allowed to use and exercise it with each client. The domain-mode loopback fallback uses Nginx and the issued wildcard certificate.

For domain mode, create matching DNS-only records for the connection and subscription hostnames. Set `ACME_EMAIL` and `ACME_SHA256` using an independently verified SHA-256 for the [upstream acme.sh 3.1.7 GitHub tag tarball](https://github.com/acmesh-official/acme.sh/archive/refs/tags/3.1.7.tar.gz). This preview requires that digest as an input. Configure the existing root-owned mode-0600 `/root/.secrets/cloudflare/acme.env` or set `CF_TOKEN_FILE` to another protected path. Its plain-data format is `CF_Token=YOUR_TOKEN`. Scope the active token to the Cloudflare zone with Zone Read and DNS Edit. Token and zone access are checked before issuance, and DNS write access is exercised when acme.sh creates the TXT challenge records.

For IPv4-only mode, distribute the public `/etc/vpn-deploy/ipv4-ca.pem` over an authenticated channel and configure client trust before importing the profiles. The private CA key is retained on the server for unattended renewal. Use a client that supports custom CA trust and IP SAN verification. Some clients may require platform-level trust configuration or may lack this capability. Always keep server certificate verification enabled.

Run on a fresh Debian 12 amd64 VPS with systemd. Take a provider snapshot first. Set the desired ports in the config and open them in your provider and host firewall as appropriate. The example ports differ from the VMISS production settings. TCP is used for REALITY, XHTTP, AnyTLS, Trojan, VMess and HTTPS subscriptions. Hysteria2 and TUIC use UDP. Shadowsocks uses both.

```bash
sudo bash install.sh --config /path/to/server.env
```

The Mihomo REALITY node includes `reality-opts.support-x25519mlkem768: true` and `client-fingerprint: chrome`, matching the tested Clash Verge v2.5.10 / Mihomo v1.19.34 compatibility configuration. The option is generated automatically; no manual profile edit is required. The installer generates credentials, certificate files, eight VPN inbounds, the three token-protected subscription files and a persistent systemd renewal timer. Each deployment uses a single connection address and produces eight Mihomo entries, eight Shadowrocket entries and five v2rayNG entries. Access the profiles at `https://SUBSCRIPTION_HOST:SUBSCRIPTION_PORT/TOKEN/PROFILE` in domain mode or use the configured public IP in IPv4-only mode. Profile names are `mihomo.yaml`, `shadowrocket.txt` and `v2rayng.txt`. The token is the `subscription_token` field in the root-only `/etc/vpn-deploy/secrets/credentials.json`. Treat the URL and profiles as credentials.

## Verify an installation

- Check `systemctl is-active xray sing-box nginx vpn-cert-renew.timer` and confirm the expected TCP and UDP listeners.
- Run `sudo systemctl start vpn-cert-renew.service` and inspect `sudo journalctl -u vpn-cert-renew.service -n 60`. A run before the certificate is due exercises the timer's command path.
- Check HTTPS from a separate machine with the expected hostname or IP. For IPv4 mode use `curl --cacert ipv4-ca.pem` and confirm the same endpoint fails from an environment where the private CA is absent. Confirm the correct token returns the profile and a wrong token returns 404.
- Import the profiles on the actual clients, test all supported protocols and verify server trust and identity failures. Exercise a due renewal and forced service failure on a disposable host before production use.

## Rollback scope

A candidate certificate must pass chain, lifetime, SAN and key matching checks before activation. The installer publishes each pair through one atomic symlink change. On a reload or restart failure it restores the previous certificate pair and attempts to recover affected services. A failed first install removes toolkit configuration, units and certificates and restores the Debian default Nginx site link. APT package changes, service accounts, previously installed binaries and successfully downloaded pinned binaries are retained. Restore the provider snapshot for a full host rollback or interrupted installation recovery. Existing configured deployments are refused. The installer leaves SSH and firewall configuration alone.
