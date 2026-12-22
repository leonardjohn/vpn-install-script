---
name: vpn-deployment-toolkit
description: "End-to-end self-hosted multi-protocol VPN deployment and lifecycle management, from blank VPS provisioning, SSH key-only access, network/port preflight and verified source selection to Xray/sing-box/Nginx, domain or IPv4-only addressing, REALITY, Cloudflare DNS-01 certificates, automatic renewal, private subscriptions and QR codes, real client testing, BBR, traffic accounting and quotas, backup/recovery, SSH post-quantum checks, safe upgrades and release development. Use for this repository, existing or future eligible VPSs, macOS/Linux operator workflows, troubleshooting and one-click installers. Distinguish the original manual build and historical releases from the latest verified source."
---

# VPN Deployment Toolkit — end-to-end workflow

Use the actual Toolkit as the implementation, not a second untested installer. Resolve the repository root and inspect its current source/docs before acting. The skill is guidance, not authorization to execute changes. Prefer the simplest supported route and a reusable, automatic, auditable workflow. Start with [project baseline and evolution](references/project-history.md). The dated source identity is a checkpoint, not a claim that the repo never advances.

## Route the task

| User intent | Read next |
|---|---|
| New VPS, initial setup, one-click installation, host eligibility, network ports | [Fresh deployment](references/fresh-deployment.md) |
| Protocols, binary pins, REALITY, domain/IPv4, Cloudflare, certificates | [Architecture and certificate lifecycle](references/architecture-certificates.md) |
| Mihomo/Clash Verge, Shadowrocket, v2rayNG, URLs/QR and live tests | [Clients and acceptance](references/client-acceptance.md) |
| Production fleet audit, health, troubleshooting, renewal, BBR, traffic, quotas | [Operations and traffic](references/operations-traffic.md) |
| Existing upgrades, rollback/recovery, implementation, package/testing/Git review | [Recovery and release development](references/recovery-development.md) |

For SSH-specific diagnosis or CLI rollout use this checkout's docs/CD4.9-SSH-PQ.md and the SSH section of the operations reference. Optional independently installed specialist skills can help, but this repository skill has no personal-skill dependency. Do not require a new SSH installation.

## 1. Identify and protect

- Confirm authorized host and task, existing vs genuinely unused deployment, OS/version/architecture, operator access and provider console/recovery, public IP, addressing choice, billing allowance/day/timezone, client apps and desired protocols. Use aliases rather than guessing actual server details. Verify keys and trusted host fingerprints via a separate trusted route. Never request or expose private SSH keys, DNS tokens, credentials, CA private keys, subscription URLs or QR images in chat/public source.
- If existing: audit read-only first, identify managed/standalone and actual installed release, hashes and traffic backend. Capture version, identity, listeners, services, certs, BBR, firewall, DNS and health privately. Never fresh-install over existing service state or replace configs because a management command is missing. Backup before a separately authorized narrow change.
- If fresh: choose an eligible **disposable** native test VPS for a candidate build. Verify provider firewall and guest firewall independently, do not flush rules/disable security controls to pass the gate. Keep independent SSH and console access. Use the supported platform/mode matrix and native checks; unsupported configurations stop.
- Confirm source provenance and exact release hash/tree. Read the latest matching source docs and actual code/help, not just a version string or archived roadmap. If current source is unavailable, retrieve the exact trusted archive or request it rather than inventing missing flags or installers. Current vendor docs/published digests should be checked for any new version or security claim.

## 2. Configure only the intended installation

- Use current pinned Xray and sing-box release artifacts, verify archive digests and ELF architecture, Nginx via trusted platform package repositories and pinned acme.sh. Do not silently substitute latest releases.
- Use domain mode with DNS-only controlled hostnames, verified DNS-01 cert and local loopback REALITY fallback; or public IPv4 mode with separately verified DNS REALITY target/SNI, pinned private CA and proper IP SAN, actual client trust. Never use IP as REALITY SNI, assume random SNI is valid, or disable certificate verification. Explicitly require client support for private CA before choosing IPv4 mode.
- Preserve standard eight protocols and appropriate TCP/UDP ports; avoid exposing fallback publicly, reserve it in IPv4 mode. Generate per-instance credentials and REALITY keys locally. Verify configurations with pinned engines and Nginx before startup. No arbitrary cloud API firewalls, external domain registration, DNS edits, package repo changes, or production mutation without review and authorization.
- Prefer the combined CD4.9 fresh candidate entry point only for eligible fresh hosts. Start with --platform-check and --check. Confirm the exact named host, configuration, billing policy and installation consequences before executing install. Preserve the separation of the core, traffic meter, and publisher phases; a failure in a later phase may leave earlier successful state. Inspect and recover, never rerun blindly.

## 3. Verify before accepting

- Require new independent SSH login, native service stability, expected listeners, config validation, exact pinned binaries, certificate chain/SAN/key/expiry, renewal timer and correct token-protected HTTPS response with negative tests. Test actual client traffic for all required protocols, upload/download and UDP relay; client profile generation or delay-only display is not connection proof.
- Verify three profile formats, links/QR exports and privacy, actual client trust. Don't apply legacy manual profile counts to current renderer.
- Check traffic direction, configured local billing calendar, timer/publisher state, correct subscription usage headers, wrong-token behavior, manual reset archive and untouched provider billing. Avoid destructive quota tests on production. Classify native fixture vs native fresh vs operator-reported live results; actual automatic rollover, reboot, recovery and renewal are separate gates.

## 4. Maintain and improve

- Operate the installed command family and traffic backend only. Separate inspect/sample/secret-display/change; do not assume every status command is read-only (CD4.7 samples). Confirm privilege mode and real policy. Don't commit private configuration or logs.
- Prefer additive, transactionally backed-up changes with matching installed hashes. Preserve engine config, credentials, certificates, pinned binaries, DNS, existing firewall/SSH and traffic policy unless explicitly scoped. For BBR check kernel/conflicts; for SSH PQ verify live negotiation before considering changes. Keep passwords disabled, host-key validation enabled.
- For development use isolated clean source, exact-base patches, fixtures/native tests, secure archives, manifest verification, review branch, exact tree acceptance. Deliver actual ZIP/checksums/test report/update notes/patch when requested, not a promise. Never infer production acceptance from a source merge. No publication or live install unless authorized.
- Report actual evidence, unresolved gates and next step. If existing fleet is healthy/compliant, do not modify merely to match a newer source. Keep useful user instructions paste-ready, one gate at a time, and explicitly label where to execute (Mac vs VPS root vs test host).


## Repository security (CD4.9-SEC1)

- Before committing or proposing publication, scan staged changes with the repository's Gitleaks wrapper (`bash tools/security/scan-secrets.sh --staged`); for a complete non-shallow local clone, also run `--history`. Report actual scan results and remaining scope. Missing scanner, incomplete history, findings or CI failures are review gates, not grounds to claim success.
- Never store real deployment identities, secret-bearing configs, subscription exports, recovery archives or raw scan findings in public source. Use fictional example domains/hosts; keep private config outside the checkout. Review the opt-in hook, CI and owner-side push protection in [the repository security guide](../../../docs/CD4.9-SEC1-REPOSITORY-SECURITY.md). Do not rotate or rewrite history without a confirmed reason and reviewed plan.
- The old hostname-triggered legacy fresh-install preset is retired. Use explicit protected configuration or current interactive deployment; never reuse public placeholder hostnames on a live host.
