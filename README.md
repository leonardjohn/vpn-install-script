# VPN Deployment Toolkit v0.1.0-pre9

Fresh installation for Debian 12 amd64 with systemd. Run `sudo bash install.sh` for guided installation or `sudo bash install.sh --config /path/to/server.env` for automation. After installation, `sudo vpn-sub` opens the subscription menu. Use `sudo vpnctl status`, `sudo vpnctl health`, `sudo vpnctl config`, `sudo vpnctl ports`, and (only when needed) `sudo vpnctl credentials` for operational inspection. The credentials command prints client-facing secrets but never the REALITY private key or subscription/Cloudflare tokens.

See [README-UPDATE.md](README-UPDATE.md) for installation, certificate trust and subscription exports. See [TEST-REPORT.md](TEST-REPORT.md) for verification coverage.
