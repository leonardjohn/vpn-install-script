# VPN Deployment Toolkit v0.1.0-pre9.3

Fresh installation targets Debian 12 amd64 with systemd. After verifying the downloads, use the standalone bootstrap with the local release archive.

```bash
sudo bash bootstrap.sh --archive vpn-install-script-v0.1.0-pre9.3.zip
```

For an existing toolkit deployment, use `sudo bash vpn-bbr-update.sh upgrade` to install the corrected management tools without reinstalling. Use `sudo vpnctl status` to inspect a pre9.3 installation.

See [README-UPDATE.md](README-UPDATE.md) for policy selection, restoration and release verification. See [TEST-REPORT.md](TEST-REPORT.md) for tested and pending scenarios.
