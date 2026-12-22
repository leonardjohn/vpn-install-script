# VPN Deployment Toolkit — CD4.9 consolidated release candidate

**CD4.9 + SSH-PQ1.1 integration candidate:** [Optional post-quantum SSH verification and CLI integration](docs/CD4.9-SSH-PQ.md). The accepted SSH payloads are carried forward without changing the CD4.9 native fresh-install gates. No automatic SSH policy change.

**CD3.3.8 validation candidate.** Native fixture regression passed on Oracle Linux 9.8 ARM64 (200/200) and Debian 12 amd64 (203/203). See [verification and limitations](docs/CD3.3.8-VERIFICATION.md) and [corrective changes](README-UPDATE.md). CD3.3.8 has not completed a native fresh-install acceptance test.

**Daily operations:** [Command Reference — management, subscriptions, DNS, BBR, traffic status, manual reset and recovery](docs/COMMAND-REFERENCE.md). Choose the command family that matches your installed deployment.

**CD4.8A/B existing-fleet acceptance:** [Final acceptance record](docs/CD4.8AB-FINAL-ACCEPTANCE.md). Unified fleet status and quota-aware unblocked manual reset passed on existing hosts. [Reset and separate explicit release](docs/CD4.8B-QUOTA-RESET.md): live blocked-release acceptance and independent CD4.5 HTTPS verification remain pending.

**CD4.8A candidate:** [Unified fleet traffic control and opt-in combined fresh installation](docs/CD4.8A-UNIFIED.md). Existing VPS runtime files are unchanged; combined Debian 12 installation requires native acceptance.

**CD4.9 consolidated candidate:** [release scope, acceptance status and future installation runbook](docs/CD4.9-FINAL-REVIEW.md). The recommended fresh entry point is `install-vpn.sh`: interactive or protected config, explicit billing, core VPN + traffic accounting + subscription usage publication. Both domain mode and [IPv4/private-CA mode](docs/CD4.9D-IPV4.md) are available as candidates. Existing deployments are not changed.

## Repository security (CD4.9-SEC1)

See [repository security and privacy hardening](docs/CD4.9-SEC1-REPOSITORY-SECURITY.md) for local history/staged secret scans, optional pre-commit protection, GitHub Actions and owner-side security settings. The public legacy hostname preset is retired; use interactive inputs or a private explicit configuration. This update does not deploy or modify any VPS.

## AI-assisted deployment skill

The repository includes the [vpn-deployment-toolkit agent skill](.agents/skills/vpn-deployment-toolkit/SKILL.md), covering the entire VPN lifecycle: fresh installation, protocols, certificate and DNS automation, subscriptions, fleet management, traffic accounting, security, recovery and development. Consult the [skill usage guide](docs/SKILL-USAGE.md) for Codex and ChatGPT invocation examples. The skill is documentation-only and does not execute or authorize installation, alter runtime behavior or change native acceptance gates.

## Combined fresh-install candidates

| Platform | Domain mode (ACME) | Public IPv4 mode (private CA) |
|---|---|---|
| Debian 12 AMD64 | Candidate | Candidate |
| Debian 13 AMD64 | Candidate | Candidate |
| Oracle Linux 9 ARM64 (9.x) | Candidate — narrow nft/firewall baseline | Candidate — same baseline |

Native fresh-install acceptance for all six combinations remains pending.
The supported pair is based on OS, version, architecture and host eligibility,
not the VPS provider's brand. Unsupported or already deployed hosts are
refused by the combined installer. The previous core-only installer and
the earlier Debian 12 traffic wrapper remain separate, narrower entry points.
See [platform support](PLATFORM-SUPPORT.md) and the [Oracle prerequisites](docs/CD4.9C-ORACLE9.md).

## Important Oracle prerequisite: QR encoder

The installer requires `qrencode` for the existing subscription QR export feature. It does not enable third-party repositories automatically. If `qrencode` is not already installed or available from an enabled trusted Oracle Linux repository, preflight stops before package installation. Oracle documents `oracle-epel-release-el9` as the release package for its EPEL mirror; EPEL is separate from the core BaseOS/AppStream repositories. Review your repository policy before enabling it. See [Oracle repository documentation](https://docs.oracle.com/en/operating-systems/oracle-linux/software-management/sfw-mgmt-AvailableYumRepositories.html) and [Oracle EPEL release packages](https://public-yum.oracle.com/getting-started.html).

## Installation on a future disposable VPS

Verify the release and extract the source on a genuinely unused, eligible host.
For the combined CD4.9 candidate, use:

```bash
bash install-vpn.sh --platform-check
sudo bash install-vpn.sh --check
# Only after successful preflight and deliberate authorization:
sudo bash install-vpn.sh
```

Select domain or IPv4, enter the billing policy and review the inputs. The
check does not install, and the interactive install requires typing INSTALL.
For unattended mode edit the appropriate protected example under `config/`,
then supply all billing fields explicitly:

```bash
sudo bash install-vpn.sh --config /root/vpn-new.env \
  --quota-bytes 200000000000 --reset-day 1 --timezone UTC --check
# Replace the illustrative quota/cycle with the actual provider policy.
# Only on an eligible unused test VPS after affirmative review:
sudo bash install-vpn.sh --config /root/vpn-new.env \
  --quota-bytes 200000000000 --reset-day 1 --timezone UTC --confirm-install
```

See [domain requirements](docs/CD4.9C-ORACLE9.md) and
[IPv4 requirements and CA export/import](docs/CD4.9D-IPV4.md). Do not
run this on an existing VPN host or disable a firewall to pass the gate.
The counter-only addon creates only its own traffic table and does not
alter unrelated firewall policy or provider security lists; fresh quotas
are display/accounting limits, not hard enforcement. Oracle requires its
existing native nftables RPM and inactive, non-enabled recognized firewall
managers; default images may refuse. SELinux remains enabled where active.

The legacy `install.sh` command is the core-only path for its existing
Debian 12 and Oracle 9 scope; Debian 13 is explicitly gated through the
combined frontend's staged adapter. It does not configure CD4.9's full
traffic and subscription usage lifecycle by itself. The historical
`install-with-traffic.sh` wrapper remains a narrower Debian 12 domain
candidate; use `install-vpn.sh` for the new platform/mode choices.

## Existing deployment upgrade

Take a provider snapshot or a verified off-host recovery archive before an upgrade. The CD3.3.8 management upgrader preserves the supported pre9, pre9.3, CD2, CD2.1 and CD2.2 paths and adds release-specific CD3, CD3.3.2, CD3.3.3, CD3.3.4, CD3.3.5, CD3.3.6 and CD3.3.7 component/hash baselines. It updates only the management helper payload and CLI link; it does not reinstall VPN engines, regenerate credentials, renew certificates, mutate DNS, change firewall/SSH/qdisc/MTU settings or restart services.

```bash
sudo bash upgrade.sh
```

Do not use the fresh installer to upgrade an existing VPS.

## DNS and certificates

CD3.3.5 requires an explicit `sudo vpn-dns recover --token-file /root/.secrets/cloudflare/dns.env` to reconcile a pending DNS transaction. Recovery may mutate previously authorized DNS state; dry runs never recover or write local state. Conflicting record IDs, names, types, ownership, contents or local manifests fail closed. See `docs/MULTI-VPS-DNS-ARCHITECTURE.md` and `docs/CD3.3.8-VERIFICATION.md`. CD3.3.8 preserves the CD3.3.7 runtime safeguards, Oracle SELinux listener handling and the optional Nginx retry, and adds executable-label and sustained startup checks.

DNS registration remains opt-in. Cloudflare API redirects are refused; token files are opened through a no-follow descriptor and must be root-owned mode 0600. TLS certificate chain and hostname verification remain mandatory. Oracle uses `/etc/pki/tls/certs/ca-bundle.crt`; Debian uses `/etc/ssl/certs/ca-certificates.crt`.

## Oracle native fixture validation

On Oracle Linux 9 ARM64, extract the source/package and run as an ordinary user:

```bash
bash tests/run-oracle9-cd3-validation.sh
```

This runs isolated regression fixtures and shell checks only. It does not install packages, modify `/etc`, change services/firewall settings or contact Cloudflare. It is not a fresh-install test.

## Verification status

See `PLATFORM-SUPPORT.md`, `CD3-IMPLEMENTATION-REPORT.md`, `TEST-REPORT.md` and `BUILD-INFO.txt`. Fixture tests and static checks are not equivalent to native Oracle installation, SELinux runtime validation, public ACME issuance, live DNS propagation or external VPN client traffic. This is a candidate build, not production-certified.


## CD3.2 nested Oracle namespace fix

CD3.2 supports Oracle per-instance service hostnames nested at multiple levels beneath the Cloudflare zone. The configured Cloudflare zone remains unchanged; the DNS validator now accepts true nested descendants and rejects deceptive suffixes. Original source base commit: `7c37a8796cd3e365222d2fa2f51a6456dd2e9426`.

### CD4.5 operational tooling (optional; consolidated review candidate)

See [Operations, subscription traffic display and quota](docs/OPERATIONS-CD4.5.md)
for reusable audits, recovery, validation and opt-in monthly per-VPS usage metadata and quota enforcement. This source
candidate keeps the installed CD3.3.8 management version and existing install/
upgrade behavior. No new operational or traffic service is enabled by default.
See [final acceptance](docs/CD4.5-FINAL-ACCEPTANCE.md) for operator-reported native and live verification on both supported platforms, remaining gates and the exact historical archive required by the phased validation wrappers.

### CD4.7 fleet traffic monitoring add-on (consolidated live acceptance)

CD4.7 adds one-command fleet audits, optional client-facing VPN transport
accounting, per-server monthly billing policies, manual resets with history,
and subscription header publication to **already deployed** compatible
Debian VPSs. See [CD4.7 consolidated acceptance](docs/CD4.7-FINAL-ACCEPTANCE.md)
and [subscription publishing](docs/CD4.7D-SUBSCRIPTION.md).

The two reviewed existing layouts (managed pre6 Debian 12 amd64 and legacy
Debian 13 amd64) passed operator live installation, traffic and reset tests,
scheduled publication and client bandwidth display confirmation. The original
fresh-install, management-upgrade, CD4.5 traffic/quota and binary/certificate
payloads are unchanged. CD4.7 is not a generic fresh-install path, and will
not automatically migrate existing CD4.5 traffic state or enable enforcement.

Configure a **private** policy from [the illustrative example](config/fleet-policy.example.json)
with actual SSH aliases, login modes, provider quotas, reset days and confirmed
timezones. Do not commit the real policy, logs or backup files. Start with
the read-only preparation command, not the write-confirmation flags:

```bash
bash vpn-toolkit.sh --prepare-traffic --fleet-policy /path/to/FLEET-POLICY.json
```

For reviewed existing deployments only, the separate explicitly authorized
meter installation and subscription publication commands are documented in
[CD4.7C](docs/CD4.7C-TRAFFIC.md) and [CD4.7D](docs/CD4.7D-SUBSCRIPTION.md).
Live monthly rollover, reboot/restore, private dependency maintenance and
legacy certificate-renewal concurrency remain acceptance/maintenance gates.
