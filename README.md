# VPN Deployment Toolkit v0.1.0-pre10 — CD3 multi-platform candidate

## Supported fresh-install platforms

- **Debian 12 amd64** (`x86_64`) using APT and the `www-data` Nginx account.
- **Oracle Linux 9 ARM64** (`aarch64`) using DNF, the `nginx` account, Oracle's system CA bundle and SELinux file-context integration.

The installer detects the exact OS/version/architecture pair and refuses other combinations. The Debian path retains its existing package set and service layout. Oracle support is implemented as a platform adapter; it does not use the Debian package manager.

## Important Oracle prerequisite: QR encoder

The installer requires `qrencode` for the existing subscription QR export feature. It does not enable third-party repositories automatically. If `qrencode` is not already installed or available from an enabled trusted Oracle Linux repository, preflight stops before package installation. Oracle documents `oracle-epel-release-el9` as the release package for its EPEL mirror; EPEL is separate from the core BaseOS/AppStream repositories. Review your repository policy before enabling it. See [Oracle repository documentation](https://docs.oracle.com/en/operating-systems/oracle-linux/software-management/sfw-mgmt-AvailableYumRepositories.html) and [Oracle EPEL release packages](https://public-yum.oracle.com/getting-started.html).

## Installation

Verify the release ZIP against its SHA256 manifest, extract it on a fresh supported VPS, and run:

```bash
sudo bash install.sh
```

For unattended installation, prepare a protected config file and run:

```bash
sudo bash install.sh --config /path/to/server.env
```

The installer refuses existing managed deployments, existing independent Nginx configurations, Apache/httpd, existing engine binaries that do not exactly match the pins, occupied ports and unsupported platform pairs. It does not change firewalld, nftables, iptables, UFW or Oracle Cloud security lists. It reports the required ports for the operator to authorize separately.

On Oracle Linux, SELinux remains enabled. The installer adds narrow persistent file-context rules for the TLS directory and subscription content, applies them with `restorecon`, and removes only rules it created if the installation rolls back. It refuses to continue if SELinux is enabled but the required policy tools are unavailable.

## Existing deployment upgrade

Take a provider snapshot or a verified off-host recovery archive before an upgrade. The CD3 management upgrader accepts the previously supported exact pre9, pre9.3, CD2, CD2.1 and CD2.2 component/hash baselines. It updates only the management helper payload and CLI link; it does not reinstall VPN engines, regenerate credentials, renew certificates, mutate DNS, change firewall/SSH/qdisc/MTU settings or restart services.

```bash
sudo bash upgrade.sh
```

Do not use the fresh installer to upgrade an existing VPS.

## DNS and certificates

DNS registration remains opt-in. Cloudflare API redirects are refused; token files are opened through a no-follow descriptor and must be root-owned mode 0600. TLS certificate chain and hostname verification remain mandatory. Oracle uses `/etc/pki/tls/certs/ca-bundle.crt`; Debian uses `/etc/ssl/certs/ca-certificates.crt`.

## Oracle native fixture validation

On Oracle Linux 9 ARM64, extract the source/package and run as an ordinary user:

```bash
bash tests/run-oracle9-cd3-validation.sh
```

This runs isolated regression fixtures and shell checks only. It does not install packages, modify `/etc`, change services/firewall settings or contact Cloudflare. It is not a fresh-install test.

## Verification status

See `PLATFORM-SUPPORT.md`, `CD3-IMPLEMENTATION-REPORT.md`, `TEST-REPORT.md` and `BUILD-INFO.txt`. Fixture tests and static checks are not equivalent to native Oracle installation, SELinux runtime validation, public ACME issuance, live DNS propagation or external VPN client traffic. This is a candidate build, not production-certified.
