# RackNerd production verification record — pre10 Phase C/D2

Date: 2026-12-13 (user-provided command output)
Host: `racknerd-82e5e47`
Platform: Debian GNU/Linux 12 (bookworm), x86_64
Connection: existing SSH alias `rn-los` (key authentication)

## Upgrade outcome

- In-place management upgrade completed to `0.1.0-pre10-phase-cd2`.
- Original deployment version `0.1.0-pre9` remained unchanged in `/etc/vpn-deploy/state.json`.
- `component-state.json` correctly recorded the separate management version and component hashes.
- The exact installed legacy helper baseline was verified before upgrade: `13ee09141c7d86ee8b38995454ce1b5f6ca2b94646759aeab80b4300d32dc2a4`.
- The transactional rollback backup was retained at `/etc/vpn-deploy/upgrade-backups/0.1.0-pre10-phase-cd2/backup.json`.
- Xray, sing-box, and nginx remained active; the reported TCP/UDP listeners remained present.
- Existing domain settings were preserved: `reality-rn.btphost.com`, `web-rn.btphost.com`, and `btphost.com`.
- DNS registration remained intentionally inactive; no `/etc/vpn-dns/registration.json` manifest was created and no registration command was run.

## Production-discovered wrapper correction

The first post-upgrade invocation of `/usr/local/bin/vpn-dns --help` exposed a symbolic-link path-resolution defect: the wrapper looked for `vpn_dns.py` under `/usr/local/bin` instead of its installed directory. The wrapper was corrected to resolve `BASH_SOURCE[0]` with `readlink -f`, then locate the Python module alongside the resolved script.

- Original wrapper hash: `68a1c6faa26f64bb0ef4e5c83999ac7f454da47f9b5057492cb5e87738cc411e`.
- Corrected wrapper hash: `aec806111aea9ffd69af21a1e08618e50806edd24c1c773f25f3ea8cfc904780`.
- A root-only copy of the original wrapper and component metadata was retained under `/root/vpn-pre10-phase-cd2-cli-fix-20261213T152957Z/`.
- The corrected `vpn-dns --help` displayed usage successfully; component hash metadata matched; `vpnctl version` continued to report management pre10 and original deployment pre9; all three VPN services were active.

## Scope and limitations

This is evidence of a live RackNerd in-place management upgrade and wrapper correction, not full production certification. No live Cloudflare registration, DNS propagation, public ACME issuance/renewal, new-hostname VPN client traffic, Oracle ARM64 host execution, or fresh-install test was performed.
