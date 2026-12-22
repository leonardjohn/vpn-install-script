# Use the VPN Deployment Toolkit agent skill

The repository includes a portable, instruction-only skill named **vpn-deployment-toolkit**. It covers the full installation and maintenance workflow, from a new eligible VPS through all eight protocols, certificate management, subscriptions, traffic accounting, security, recovery and further Toolkit development.

[Read SKILL.md](../.agents/skills/vpn-deployment-toolkit/SKILL.md). This is an agent workflow, **not an installer, a command, a VPS service or authorization to change a server**. The actual implementation remains this repository's scripts, locks, version-specific documentation and tests. Use the skill on a trusted, reviewed checkout.

## 1. Layout

```text
.agents/skills/vpn-deployment-toolkit/
├── SKILL.md
├── agents/
│   └── openai.yaml
└── references/
    ├── project-history.md
    ├── fresh-deployment.md
    ├── architecture-certificates.md
    ├── client-acceptance.md
    ├── operations-traffic.md
    └── recovery-development.md
```

The public repository copy is self-contained. It retains technical workflows and source checkpoints, but deliberately redacts real production aliases, addresses, private DNS names, private backup details and personal skill identifiers. It has no dependency on separately installed SSH skills; consult [SSH-PQ management](CD4.9-SSH-PQ.md) for that workflow.

## 2. Use with Codex (local checkout)

If you already have a clean checkout, use it; do not clone over an existing directory. Otherwise:
```bash
git clone https://github.com/leonardjohn/vpn-install-script.git
cd vpn-install-script
```

Check out the reviewed revision that contains this skill. Start Codex in the repository root (for example, run `codex` if the CLI is installed and configured). Codex discovers repo-scoped skills from `.agents/skills/`. Enter `$` or use the skill selector and select `$vpn-deployment-toolkit`, or make an explicit request in the prompt:
```text
Use $vpn-deployment-toolkit to review this checkout and plan a new
Debian 12 AMD64 domain-based VPN deployment. Read-only planning first.
```
If a personal skill with the same name exists, select the repository copy or explicitly ask Codex to use `.agents/skills/vpn-deployment-toolkit/SKILL.md` and its references. The skill is guidance, not a shell command; do not paste the prompt into a shell.

For current discovery and invocation details, see [Build skills](https://learn.chatgpt.com/docs/build-skills) and [Agent Skills](https://developers.openai.com/codex/skills/).

## 3. Use with ChatGPT

A GitHub checkout does not automatically add a skill to your personal ChatGPT Skills directory. If the skill was already installed personally, invoke `@vpn-deployment-toolkit` (or choose it from the available skills). To use the repository revision specifically, provide repository/source access in the conversation and ask ChatGPT to use the path `.agents/skills/vpn-deployment-toolkit/SKILL.md` together with its six references. Alternatively, import the complete skill directory using the personal skill installation workflow available in your ChatGPT environment. Do not import only SKILL.md and lose its reference files. Review the source revision and contents before installing. Do not share secret configs or credentials.

Example prompt:
```text
Use @vpn-deployment-toolkit to plan a fresh VPN deployment on an eligible
Oracle Linux 9 ARM64 VPS. No changes until I review the platform,
firewall, addressing, certificate and billing preflight.
```
If the skill is unavailable in the selector, check the Skills directory, or provide the complete folder and explicitly request its use. The repository copy and the personal copy are separately maintained; updating one does not update the other.

## 4. Example requests

| Task | Prompt |
|---|---|
| New deployment | Use the repository VPN skill to plan a new eligible Debian 13 VPS with domain/ACME, all eight protocols and subscriptions. Preflight only. |
| Domainless deployment | Review an unused Oracle Linux 9 ARM64 VPS for IPv4/private-CA eligibility, separate REALITY SNI, verified client trust, and actual billing policy. Stop if the firewall gate refuses. |
| Existing deployment | Audit my named managed or standalone VPS; identify the installed release and compatible addon. Do not reinstall or change runtime state. |
| Subscriptions | Verify the current renderer, profile counts, QR export ownership and TLS/negative token tests without exposing credentials. |
| Fleet operations | Check health, SSH hybrid negotiation and traffic publisher status for the authorized aliases. Distinguish sampling from inspection. |
| Traffic reset | Plan a manual reset for exactly one confirmed target. Verify the backend and archive/billing preservation; do not release blocked services implicitly. |
| Development | Inspect the exact current commit/tree, implement the requested compatible change in a review branch, run available regression tests and produce a verified incremental patch. No production changes. |

## 5. Follow the phase gates

1. Verify the exact checkout, authorized host, privilege mode and fresh/managed/legacy state.
2. Audit and preflight before choosing an installer, addon or upgrade; take a verified recovery backup before a production change.
3. Review the proposed addressing, ingress, certificate, credentials, package and quota/cycle settings.
4. Execute only after separate explicit approval of the named host and requested change. A skill invocation is not install/SSH/DNS/traffic/reset consent.
5. Validate actual native behavior and independent live client and SSH access. Distinguish fixture, operator-reported, native and deferred tests.

For an eligible unused test VPS, the existing entry points remain:
```bash
bash install-vpn.sh --platform-check
sudo bash install-vpn.sh --check
```
Do not run the fresh installer on an existing deployment. The six CD4.9 native platform/mode acceptance combinations remain pending at the implementation checkpoint; the skill cannot bypass that gate. If a later install phase fails, inspect retained state rather than rerunning the fresh installer.

Never disable firewalls/SELinux, host-key checking or TLS verification to pass a check. Keep tokens, credentials, CA/private SSH keys, subscription links/QRs, real policies, logs and recovery material outside Git.

## 6. Keep it current

When modifying the Toolkit, update the affected reference(s) in the same review as the actual implementation/documentation; verify commands, platform scope and release evidence. The historical implementation checkpoint in project-history.md is not a guarantee of the latest remote main or live fleet condition. Prefer current verified source and current official documentation over archived instructions.

Ordinary source/skill changes do not update installed VPSs or personal ChatGPT skills. Existing compliant deployments require no new installation merely because this guide is present.

Related references: [Command Reference](COMMAND-REFERENCE.md), [CD4.9 review](CD4.9-FINAL-REVIEW.md), [IPv4 mode](CD4.9D-IPV4.md), [SSH-PQ](CD4.9-SSH-PQ.md), [Platform Support](../PLATFORM-SUPPORT.md).


For repository security and publication reviews, use the [CD4.9-SEC1 security guide](CD4.9-SEC1-REPOSITORY-SECURITY.md) together with the skill. Ask for staged and reachable-history scan evidence, not secret values or raw scanner output.
