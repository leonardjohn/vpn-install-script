# CD4.7A — unified lifecycle entry point: read-only audit candidate

> Superseded as an acceptance record by [CD4.7 consolidated acceptance](CD4.7-FINAL-ACCEPTANCE.md). This document describes the original phase and its instructions/limits.

**Base:** published CD4.5 commit `1f9fffc56bc2c980e2a5abe252237d7cf2cb347f`,
Git tree `2543abd414e459135c6324529acfa3356b37ed20`.

This is the first incremental step toward a one-command lifecycle installer.
It is **not** an installer, upgrade, legacy adoption, traffic-meter activation,
quota configuration or rollback release. It does not alter the existing
`install.sh`, `upgrade.sh`, supported-platform gates or production CD4.5 scripts.
The existing CD3.3.8 management identity remains unchanged.

## Run once from your ordinary Mac account

Extract the verified CD4.7A audit bundle to a new directory (outside the Git
working tree). From its root:

```bash
umask 077
set -o pipefail
bash vpn-toolkit.sh --audit \
  --target GCP_SSH_ALIAS:sudo \
  --target VMISS_SSH_ALIAS:root | tee CD4.7A-FLEET-AUDIT.json
```

Replace both placeholder aliases with your existing SSH configuration aliases.
For each target use `:root` when SSH logs in as root, or `:sudo` when that
ordinary account already has non-interactive sudo access to the vendor Python.
Do not alter SSH keys, host-key policy, sudoers or access configuration to
make the audit work. A new alias can be audited locally after login instead.
No password is requested, host-key checking is strict, and no remote source
file is uploaded: the verified script is delivered on standard input via SSH.
The targets are collected sequentially in a single invocation, including
remaining targets if an earlier target fails. The report is JSON on stdout;
progress is on stderr. Do not add Oracle or RackNerd to this rollout.

For a host without SSH alias/non-interactive sudo support, copy the verified
audit bundle privately to the intended server and run from its root directory:

```bash
sudo bash vpn-toolkit.sh --audit
```

Run as Linux root; Python 3 must already be installed. There is no automatic
dependency installation. No secrets, private URLs, raw command output or
credential/profile/key contents are printed. The audit parses only selected
metadata and the port plan, hashes four reviewed management components in
memory, records fixed path presence/types, queries service state, collects a
bounded listener summary, identifies the IPv4 default-route interface, and
checks the presence of the dedicated nftables table. This is not a firewall
ruleset or TLS analysis. Do not share unrelated diagnostic configuration
dumps. Review the report before sharing it.

## Interpret classification

| Classification | Meaning |
|---|---|
| `toolkit-compatibility-review` | Existing toolkit state; e.g. recorded pre6 or unknown management identity, unsupported platform or layout. |
| `legacy-adoption-review` | Evidence of VPN engines or management tools but no toolkit state directory. |
| `cd4.5-preflight-candidate` | Reviewed management hashes and baseline plus preliminary platform, layout, service and listener checks; **not** a production preflight PASS. |
| `existing-traffic-review` | An add-on table, state/path or traffic unit already exists. Never reinitialize/reset. |
| `fresh-install-review` | No known VPN evidence, current platform and preliminary probes; **not** permission to install. |
| `incomplete-or-conflicting-state` | Incomplete/ambiguous metadata, pending transaction, unknown fresh-host conditions or conflicting paths. Stop before changes. |

Every report has `write_authorized: false`. A successful exit code 0 means
collection completed, not that the deployment is safe to modify. Exit 1 means
one or more probes/targets failed; usable partial reports remain available.
Exit 2 means invalid invocation or incorrect privilege/platform for local
collection. Missing nftables is recorded and traffic presence is unknown
unless other installed traffic artifacts are found.

This phase does not require a quota choice. Subsequent phases will plan a
transaction only after compatibility is established, then explicitly confirm
the monthly allowance, preserve existing credentials/certificates/profiles,
capture backups, validate counting and header publication, and separately
authorize quota enforcement. Existing usage is never reset or retroactively
invented. No existing VPN services should be reinstalled to collect this audit.

## Review and integrate later (not needed to run the standalone audit)

The enclosed Git patch adds only the four new paths below:

- `vpn-toolkit.sh`
- `tools/audit/deployment.py`
- `tests/test-cd47a-audit.py`
- `docs/CD4.7A-AUDIT.md`

On the operator Mac, verify the checkout is exactly the reviewed base, with
a clean working tree, before considering an integration branch:
`git rev-parse HEAD` and `git rev-parse HEAD^{tree}` must match the above.
The bundle can be used without applying the patch. If integrating later, first
run `git apply --check /absolute/path/CD4.7A-AUDIT.patch` (no write). Review
the patch, then apply only when authorized. No push, tag or merge is part of
CD4.7A delivery. The new fixture suite runs in the verified full source tree:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B tests/test-cd47a-audit.py
```

The standalone bundle includes the test source for review, but tests that
compare the four pinned CD3.3.8 payloads require the full CD4.5 source tree.
No real VPS or Mac SSH session was used in local fixture testing.
