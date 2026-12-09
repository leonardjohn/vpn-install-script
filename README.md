# VPN Deployment Toolkit v0.1.0-pre9.2

Fresh installation for Debian 12 amd64 with systemd. For the configured RackNerd host, run the one-command bootstrap shown in [README-UPDATE.md](README-UPDATE.md). For a locally extracted source tree, run `sudo bash install.sh` for guided installation or `sudo bash install.sh --config /path/to/server.env` for automation. After installation, `sudo vpn-sub` opens the subscription menu. Use `sudo vpnctl status`, `sudo vpnctl health`, `sudo vpnctl config`, `sudo vpnctl ports`, and (only when needed) `sudo vpnctl credentials` for operational inspection. The credentials command prints client-facing secrets but never the REALITY private key or subscription/Cloudflare tokens.

See [README-UPDATE.md](README-UPDATE.md) for secure bootstrap installation, certificate trust and subscription exports. See [TEST-REPORT.md](TEST-REPORT.md) for verification coverage.

One-command installation on the configured RackNerd host (run as root):

```bash
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/leonardjohn/vpn-install-script/v0.1.0-pre9.2/bootstrap.sh | bash
```
