# Oracle edition change log

## v0.1.0-oracle9-arm64

- Forked the pre9.3 source into a separate Oracle Linux 9 ARM64 build; Debian source/release remains unchanged.
- Replaced Debian/amd64 platform guards with Oracle Linux 9/aarch64 guards.
- Switched dependency installation to DNF.
- Selected upstream Linux ARM64 Xray and sing-box assets and validate ELF aarch64 binaries before placement.
- Integrated Oracle's nginx service account for subscription access.
- Added SELinux file-context setup and a guarded `http_port_t` assignment for the HTTPS subscription listener without disabling SELinux.
- Added firewalld port integration with a record of toolkit-added ports and rollback that removes only those additions.
- Retained pre9.3 certificate automation, eight protocol renderers, subscription management, BBR manager, CLI and regression suites.


## Oracle qrfix3 correction

Fix Oracle Linux 9.x detection for VERSION_ID values such as 9.8 in installer and read-only preflight; add regression assertions.


## Proposed pre10 architecture documentation

- Documented provider/region/opaque-instance naming, one wildcard DNS record per VPS, per-instance wildcard certificate scope, Cloudflare API security, OCI IMDSv2 discovery, registry, lifecycle commands, migration and acceptance criteria.
- Documentation only: no DNS API mutation or `vpn-dns` executable is included in this change.
