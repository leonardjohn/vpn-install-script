# Oracle Linux 9 ARM64 fresh-install notes

## Scope

This guide covers Oracle Linux Server 9.x on `aarch64`. The installer also retains Debian 12 amd64 support. Other platform pairs are refused.

## Required repository/package policy

The installer uses the repositories already enabled on the host. It installs standard dependencies with DNF and does not enable third-party repositories automatically.

The `qrencode` executable is required for QR profile exports. If it is not already installed and is not visible through an enabled repository, preflight exits before package installation. Oracle provides an `oracle-epel-release-el9` release package for its EPEL mirror, but EPEL is separate from the core OS repositories. Review the repository policy and approve it before enabling; the toolkit will not do this on your behalf.

Official Oracle references:

- Oracle Linux 9 repository overview: https://yum.oracle.com/oracle-linux-9.html
- Oracle available repositories, including the EPEL mirror: https://docs.oracle.com/en/operating-systems/oracle-linux/software-management/sfw-mgmt-AvailableYumRepositories.html
- Oracle release package list: https://public-yum.oracle.com/getting-started.html

## Pinned engine assets

The current version pins remain Xray `v26.10.31` and sing-box `v1.14.4`.

- Xray ARM64 asset: `Xray-linux-arm64-v8a.zip`.
- sing-box ARM64 asset: `sing-box-1.14.4-linux-arm64.tar.gz`.

The installer requests release metadata from the official GitHub API, requires a SHA-256 digest for the exact asset, downloads only the matching official release URL, verifies the digest, checks the ELF architecture and tests both binaries before installing them. No unverified fallback download is allowed.

## SELinux

SELinux is not disabled. When enabled, `semanage` and `restorecon` are required. The installer adds exact persistent rules:

- `/etc/ssl/vpn(/.*)?` → `cert_t`.
- `/etc/vpn-deploy` → `httpd_sys_content_t` for directory traversal.
- `/etc/vpn-deploy/subscriptions(/.*)?` → `httpd_sys_content_t`.

The installer then runs `restorecon`. Existing custom rules are not replaced. For the HTTPS subscription listener, the installer also ensures the configured HTTPS subscription TCP port (8448 by default) is labelled `http_port_t`, which permits the Nginx `httpd_t` domain to bind the configured subscription port under Enforcing mode. It detects an existing mapping, preserves a matching pre-existing mapping, and refuses a conflicting mapping. Failed installation removes the port mapping only if the current transaction created it, alongside only the file-context rules it added.

## Firewall

The installer does not modify firewalld, nftables, iptables, UFW or Oracle Cloud security lists. Review the generated configuration and authorize TCP/UDP ports separately in the host and OCI network firewall layers.

## Fresh-install safety

The installer validates retained Xray and sing-box binaries by their approved absolute paths, pinned versions and ELF machine type; it does not depend on sudo `secure_path` including `/usr/local/bin`. Both binaries must be present together, executable regular files, and match the host architecture. The installer refuses an existing `/etc/vpn-deploy`, `/etc/ssl/vpn`, toolkit service units, public CLI links, unrelated Nginx configurations, Apache/httpd, unexpected engine binaries or occupied ports. It does not operate as an in-place upgrade tool.

Before a production install, take an OCI boot-volume backup or snapshot. Validate SSH key-only access and keep an independent console/recovery path. Run the installer only after reviewing `PLATFORM-SUPPORT.md` and the test report.

## Interactive wildcard DNS onboarding

For an interactive fresh install in domain mode, `install.sh` now offers optional Oracle wildcard DNS onboarding when `/etc/oracle-release` is present. If accepted, it invokes the existing `vpn-dns register` flow with OCI provider/region auto-detection, the configured Cloudflare zone, and the configured protected token file. The DNS manager displays the proposed DNS-only wildcard A record and requires the operator to type `CREATE` before making the Cloudflare change. After successful registration and recursive DNS verification, the installer applies `SERVER_ADDRESS`, `REALITY_SNI`, `TLS_CERT_HOST`, and `SUBSCRIPTION_HOST` from the protected registration manifest before certificate issuance.

This prompt is not run for non-interactive `install.sh --config` deployments, IPv4-only deployments, or non-Oracle hosts. Existing deployments are not changed; the former automatic host-specific preset is retired in CD4.9-SEC1. Use a private explicit configuration for unattended fresh installs. DNS registration is intentionally not removed by fresh-install rollback; if later installation stages fail, the operator can inspect it with `vpn-dns status` and explicitly unregister only the toolkit-owned record if desired.

## Nginx service-state rollback

Before package operations, the installer records whether the Nginx unit existed and its active/inactive and enabled/disabled states. The rollback trap is registered before package installation can start or alter Nginx. If a later installation step fails, rollback removes toolkit-owned files and units, reloads systemd, then restores the captured Nginx state. An initially active-but-disabled service is restored as active and disabled. If the Nginx unit did not exist before the transaction but is installed as a dependency, rollback leaves it stopped and disabled. Unsupported systemd unit states are rejected before package mutation.

This is a fixture-tested rollback safeguard; the Oracle production VPS is not used for destructive failure injection.

## CD3.3.7 Oracle installation candidate

Run the fixture checks in CD3.3.8-VERIFICATION.md first. A successful regression does not imply permission to take a service offline.

## Oracle port selection

The observed policy has both http_port_t on TCP 8448 and 9000 and a generic unreserved_port_t pool on 1024-32767. The parser excludes just that generic pool from its ownership set. It retains service-specific ranges, exact unreserved assignments, and unknown ranges, rejecting conflicts. It checks both the subscription listener and the local fallback when applicable. Only an available subscription port can receive a new exact HTTP rule. The fallback must already be labelled for HTTP if SELinux is enabled.

Use both of these settings together in an explicit Oracle domain configuration for the reviewed host:

    REALITY_TARGET=127.0.0.1:9000
    FALLBACK_PORT=9000

Keep SUBSCRIPTION_PORT=8448. The fallback stays on loopback. Do not open 9000 externally or reassign TCP 9443, which belongs to pki_ca_port_t on the inspected server. The shared example is a Debian/RackNerd template. Supply the correct per-instance hostnames before any deployment. Registration ownership was confirmed for the inspected Oracle host. Reuse the existing registration with a reviewed config. No re-registration or marker repair is needed.

## Controlled retry

Regular installation still declines active Nginx. The optional --resume-oracle-nginx argument is accepted only after --config PATH on Oracle. This is a real installation option and requires a maintenance window. It requires an active, disabled vendor unit with no drop-ins, a root-owned 0600 toolkit baseline containing only nginx.conf, a matching vendor RPM file digest and empty configuration include directories. It never approves an unknown, modified or enabled service. Check for unrelated web traffic or custom web content separately. These safeguards cannot establish that no one depends on the service.

After state capture and rollback registration, the option stops Nginx and checks that port 80 became free. Failed setup attempts restoration to active and disabled. Success enables Nginx as part of the deployment. Later installation includes package operations, ACME DNS-01, service startup, credential generation, SELinux file contexts and the configured network policy. Existing installer rollback can leave packages, service accounts, approved binaries and external certificate issuance effects. Keep a verified recovery copy and independent console access. No firewall changes are implemented.

## CD3.3.8 executable labels and startup gate

On Oracle with SELinux enabled, the two approved executable paths are checked for safe metadata and the installed policy default bin_t. If the current type differs, restorecon is applied only to that exact path; the type is read back before continuing. A custom default type or a missing utility fails closed. SELinux stays in the operator's existing mode. The installer validates the pinned versions and ELF architecture for pre-existing engines; the standalone installer additionally verifies the official downloaded archive digests before placement. This does not retrospectively establish cryptographic provenance of every preexisting binary.

The fresh installer now observes the three daemons over 15 seconds (four samples) and validates the complete configured listener plan before recording success. A failure invokes the existing rollback rather than writing success while an engine is failing or auto-restarting. Rollback may retain packages, service accounts, verified binary pairs with corrected policy-default labels, and external certificate issuance effects. The observation window demonstrates startup stability only, not indefinite availability.

Run unprivileged fixture tests on the exact verified archive. See CD3.3.8-VERIFICATION.md. Do not use the existing active deployments for a fresh-install test. Prior Oracle Nginx retry and HTTP port selection safeguards are retained.
