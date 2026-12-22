# Platform support and verification status

## CD4.9 combined fresh deployment (current candidate)

| Platform | Architecture | Entry point | Domain / IPv4 mode |
|---|---|---|---|
| Debian 12 | AMD64 | `install-vpn.sh` | Both candidates |
| Debian 13 | AMD64 | `install-vpn.sh` | Both candidates; opt-in staged certificate adapter |
| Oracle Linux 9 (9.x) | ARM64 | `install-vpn.sh` | Both candidates; narrow native nft/RPM/firewall requirements |

All six native acceptance tests remain pending. Do not infer eligibility from
provider name or the platform check alone. The installer refuses existing
deployments; Oracle images with active or boot-enabled recognized firewall
managers are refused without altering them. Do not disable security controls
to qualify. Domain and IPv4 modes have different certificate/REALITY
requirements. See [CD4.9 consolidated scope and review](docs/CD4.9-FINAL-REVIEW.md),
[Oracle requirements](docs/CD4.9C-ORACLE9.md), and [IPv4 requirements](docs/CD4.9D-IPV4.md).

## Optional SSH-PQ1.1 management

The [SSH add-on](docs/CD4.9-SSH-PQ.md) supports Linux/macOS operator fleet
verification and Debian 12/13 or Oracle Linux 9 server-side configuration
checks. Existing CD3.3.8 wrapper CLI-only acceptance passed on Debian 12
AMD64 and Oracle Linux 9.8 ARM64, the latter with SELinux enforcing. Live
KEX was also verified from an Intel Mac against a standalone Debian 13 host.
This is not native CD4.9 fresh-install or SSH policy-mutation acceptance.
No existing deployment migration is required.

## Historical CD3 core and management scope

The following records describe the earlier CD3 release and its tested
baselines, not the expanded CD4.9 combined candidate.

### Historical fresh installation matrix

| Platform | OS package manager | Architecture | Fresh installer | Status |
|---|---|---|---|---|
| Debian 12 | APT | amd64 / x86_64 | `install.sh` | Existing supported path retained; regression tests pass |
| Oracle Linux 9 | DNF | ARM64 / aarch64 | `install.sh` | Implementation added; native installation still pending |

The installer accepts only these exact platform/version/architecture combinations. It rejects Oracle x86_64, Debian 13, Debian ARM64 and unrecognized distributions.

## Platform-specific behavior

### Debian 12 amd64

- Nginx account/group: `www-data`.
- CA bundle: `/etc/ssl/certs/ca-certificates.crt`.
- Packages installed with APT.
- Debian default site baseline and rollback retained.

### Oracle Linux 9 ARM64

- Nginx account/group: `nginx`.
- CA bundle: `/etc/pki/tls/certs/ca-bundle.crt`.
- Packages installed with DNF.
- `Xray-linux-arm64-v8a.zip` and `sing-box-1.14.4-linux-arm64.tar.gz` are selected for the existing pinned versions; asset digests are fetched from the official GitHub release API and verified before extraction/placement.
- Nginx's packaged `conf.d/default.conf` is baselined and temporarily moved aside; rollback restores it.
- SELinux is not disabled. Exact file-context rules are added for TLS and subscription paths and rolled back only when created by this installer.
- The installer does not modify firewalld/nftables/iptables/UFW or OCI security lists.
- `qrencode` is required. The installer checks whether it is already installed or available from currently enabled repositories; it does not enable EPEL automatically.

## Management upgrade scope

The transactional management upgrader recognizes:

- Original pre9 deployment with the exact legacy `vpnctl-info.py` hash.
- Original pre9.3 deployment with the exact pre9.3 `vpnctl-info.py` hash.
- CD2 and CD2.1 component metadata with their exact historical helper hash sets.
- CD2.2 component metadata with the exact CD2.2 helper hash set.

Unknown or mismatched component states are rejected. The upgrade does not replace Xray/sing-box binaries, engine configs, credentials, certificates, firewall rules, qdisc, MTU or SSH settings and does not restart services.

## Verification status

- Source archive SHA-256: `4db4d77fe03252811ebcbc1f0dbd1191b335cba9a1e88ab49de969fa0d14c94b`.
- Bash syntax: passed for shell scripts.
- Python compilation: passed for 26 Python files.
- Platform adapter tests: 9/9 passed.
- Certificates: 10/10 passed, including platform CA bundle selection.
- Installer integration: 10/10 passed.
- Transactional upgrade: 23/23 passed, including CD2.2 prior-state acceptance.
- Other completed suites: BBR 11/11; CD2.2 security 9/9; management upgrade 9/9; ML-KEM 1/1; DNS 24/24; network optimization 4/4.
- Pre8 selected non-QR tests: 6/6 passed; the 20-second REALITY probe deadline test passed separately (1/1).
- Bootstrap, installer metadata and pre9 CLI shell checks passed.

The build container lacks `qrencode` and `zbarimg`; therefore QR-dependent pre8 tests and the complete test runner were not completed here. A previous user-reported native Oracle 9.8 ARM64 fixture run passed 55/55 tests for the CD2.2 candidate; this is not native CD3 installer verification.

## Required before production

1. Run the complete regression suite with `qrencode` and `zbarimg` on a supported test host.
2. Run the new preflight and package availability checks on the actual Oracle Linux 9.8 ARM64 VPS.
3. Confirm whether `qrencode` is available from an enabled trusted repository; do not auto-enable EPEL.
4. Exercise SELinux enforcing mode and verify Nginx can read the certificate and subscription profiles without AVC denials.
5. Verify DNF package transaction, ARM64 binary download digests, ELF architecture and engine config validation.
6. Complete fresh Oracle install on a disposable/snapshotted instance, validate services, ports, certificate renewal and client traffic.
7. Repeat Debian 12 package regression against the exact CD3 artifact.

This source revision is a development candidate, not production-certified.
