# VPN Deployment Toolkit v0.1.0-pre9.1 candidate

This preview integrates certificate issuance and renewal with a fresh Debian 12 amd64 deployment. RackNerd can reuse the previously installed Xray 26.10.31 and sing-box 1.14.4 executables when both are at their pinned paths and report the pinned versions. The original pinned installer runs when both binaries are absent. See [TEST-REPORT.md](TEST-REPORT.md) for the scope of local verification.

## REALITY probe and regression tests

The REALITY probe uses Python 3 to enforce a 20-second deadline on OpenSSL. The probe requires TLS 1.3, a trusted chain, a certificate valid for the supplied SNI hostname, and HTTP/2 ALPN. A stalled target reports a timeout separately from a TLS failure. GNU coreutils is unnecessary.

Run the suite with `bash tests/run-tests.sh` from the extracted source directory. It checks shell scripts with Bash and Python entry points with Python. For macOS testing, make sure `openssl` on `PATH` is an OpenSSL build that supports TLS 1.3, `-verify_hostname` and `-verify_return_error`. The full suite also uses jq, qrencode and zbarimg. The runner fails early if a QR tool is missing. It checks Git working-tree changes for whitespace errors when Git is available and prints a skip message for source archives outside Git. The REALITY timeout regression announces its expected 20-second wait. See [TEST-REPORT.md](TEST-REPORT.md) for platform results.

## One-command remote installation (pre9.1 candidate)

After this source change has been committed and pushed, obtain the full 40-character
commit SHA (`COMMIT`) and run this single command on a fresh Debian 12 amd64 VPS:

```bash
sudo bash -o pipefail -c 'curl --fail --silent --show-error --location --proto "=https" --tlsv1.2 "https://raw.githubusercontent.com/leonardjohn/vpn-install-script/COMMIT/bootstrap.sh" | bash -s -- --remote-commit COMMIT'
```

Replace **both** occurrences of `COMMIT` with the same full commit SHA. Do not use
`main`, a branch name, or a mutable tag in the URL. The raw bootstrap and the
source archive are both fetched using that immutable commit. The bootstrap checks
the Debian release, architecture and systemd, downloads the commit-addressed
GitHub codeload ZIP over HTTPS, checks ZIP integrity, rejects unsafe archive
members (absolute paths, traversal, backslashes, symlinks, special files,
duplicates, encrypted entries and excessive expanded size), and only then runs
the existing `install.sh`. The bootstrap reattaches stdin to `/dev/tty` so the
guided configuration prompts remain interactive when the script is piped to
Bash. Missing bootstrap utilities are installed through Debian APT.

The source archive is not authenticated by a checksum stored inside itself:
that would create a self-referential checksum. Instead, the full Git commit SHA
is the immutable source identifier used by both GitHub URLs; HTTPS protects
transport, and ZIP CRC plus strict member validation detects archive corruption
and unsafe extraction. For higher-assurance deployments, review the commit and
release contents before running the command. The bootstrap does not disable TLS
verification, use a mutable branch, or execute an unpinned `latest` download.

Optional unattended configuration (the file must already exist on the VPS and
must not be a symlink):

```bash
sudo bash -o pipefail -c 'curl --fail --silent --show-error --location --proto "=https" --tlsv1.2 "https://raw.githubusercontent.com/leonardjohn/vpn-install-script/COMMIT/bootstrap.sh" | bash -s -- --remote-commit COMMIT --config /root/server.env'
```

Read-only preflight:

```bash
sudo bash -o pipefail -c 'curl --fail --silent --show-error --location --proto "=https" --tlsv1.2 "https://raw.githubusercontent.com/leonardjohn/vpn-install-script/COMMIT/bootstrap.sh" | bash -s -- --remote-commit COMMIT --preflight'
```

This remains a fresh-install workflow. Existing managed VPN paths, units,
binaries, or independent Nginx configurations are not overwritten. Take a
provider snapshot first. Keep the SSH session open and ensure console recovery
is available. The installer retains its existing rollback scope and does not
change SSH or firewall configuration.

## Set up the deployment with bootstrap (pre9)

After verifying and extracting the release ZIP on a fresh Debian 12 amd64 VPS, use the bootstrap entry point:

```bash
sudo bash bootstrap.sh
```

For unattended setup, pass a protected configuration file:

```bash
sudo bash bootstrap.sh --config /path/to/server.env
```

Run `sudo bash bootstrap.sh --preflight` first for a read-only server report. Bootstrap runs only the scripts in the extracted release; it does not pipe remote content into a root shell. It delegates to the existing installer, which refuses collisions with managed paths, units, or an independently configured Nginx installation. It is designed for a fresh host, not an in-place overwrite of an existing VPN deployment. Take a provider snapshot before installation.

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

For domain mode, create matching DNS-only records for the connection and subscription hostnames. Set `ACME_EMAIL` and `ACME_SHA256` using an independently verified SHA-256 for the [upstream acme.sh 3.1.7 GitHub tag tarball](https://github.com/acmesh-official/acme.sh/archive/refs/tags/3.1.7.tar.gz). This preview requires that digest as an input. Configure the existing root-owned mode-0600 `/root/.secrets/cloudflare/acme.env` or set `CF_TOKEN_FILE` to another protected path. Its plain-data format is `CF_Token=YOUR_TOKEN`. Scope the active token to the Cloudflare zone with Zone Read and DNS Edit. Token and zone access are checked before issuance, and DNS write access is exercised when acme.sh creates the TXT challenge records.

For IPv4-only mode, distribute the public `/etc/vpn-deploy/ipv4-ca.pem` over an authenticated channel and configure client trust before importing the profiles. The private CA key is retained on the server for unattended renewal. Use a client that supports custom CA trust and IP SAN verification. Some clients may require platform-level trust configuration or may lack this capability. Always keep server certificate verification enabled.

Run on a fresh Debian 12 amd64 VPS with systemd. Take a provider snapshot first. Check the example ports before installing. For custom ports, use a config file. Open the selected ports in your provider and host firewall as appropriate. The example ports differ from the VMISS production settings. TCP is used for REALITY, XHTTP, AnyTLS, Trojan, VMess and HTTPS subscriptions. Hysteria2 and TUIC use UDP. Shadowsocks uses both.

Run the installer from a terminal for guided configuration.

```bash
sudo bash install.sh
```

The prompts collect the deployment mode, connection address, certificate identities, REALITY SNI and target, and optional persistent TCP congestion control. Domain mode uses the existing Cloudflare token file and prompts for the independent archive digest. IPv4 mode uses the public IPv4 address for HTTPS subscriptions. Its optional TLS hostname applies to the VPN protocol clients, while the subscription URL authenticates the IPv4 SAN. The public private-CA certificate still needs to be trusted by the relevant clients.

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

Pre9 adds the `bootstrap.sh` local entry point and the `vpnctl` operational CLI. See `CHANGELOG.md` and `TEST-REPORT.md` for exact scope and test limitations. The full regression runner still requires both `qrencode` and `zbarimg`; do not interpret the partial local suite as a production deployment certification.


## RackNerd legacy port preset

The interactive domain-mode and IPv4-mode templates retain the existing RackNerd port layout: VLESS REALITY 443/TCP, VLESS XHTTP 8443/TCP, AnyTLS 2053/TCP, Hysteria2 8444/UDP, TUIC 8445/UDP, Shadowsocks 8388/TCP+UDP, Trojan 8446/TCP, VMess WebSocket 8447/TCP, HTTPS subscriptions 8448/TCP, and the local-only REALITY fallback 127.0.0.1:9443. The templates use these values as interactive defaults; the installer still validates port availability before changing the host.
