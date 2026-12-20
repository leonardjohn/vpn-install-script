# CD4.7B1 — Offline compatibility planner

> Superseded as an acceptance record by [CD4.7 consolidated acceptance](CD4.7-FINAL-ACCEPTANCE.md). This document describes the original phase and its instructions/limits.

Base: published CD4.5 commit `1f9fffc56bc2c980e2a5abe252237d7cf2cb347f`, Git tree
`2543abd414e459135c6324529acfa3356b37ed20`. Additive continuation of CD4.7A.

The single lifecycle entry point now supports two **read-only** operations:
```bash
bash vpn-toolkit.sh --audit --target HOST_ALIAS:sudo --target OTHER_ALIAS:root
bash vpn-toolkit.sh --plan --audit-file CD4.7A-FLEET-AUDIT.json
```

The second command is entirely offline, uses the clean JSON report (not a
terminal transcript with progress messages), and can be run repeatedly without
contacting either VPS. It validates audit schema, target aliases, deployment
evidence, interface and listener ownership, and derives candidate accounting
ports. It returns action blockers, protected resources, quota-policy status,
and a staged compatibility path for a managed pre6 Debian 12 deployment or
a manually configured Debian 13 deployment. Other layouts remain unclassified.
No system configuration, state, backup, package or remote service is created
or changed; redirect stdout only if you want a local plan file. No quota is
inferred and no executable nft rule or write-capable action is generated.

The planner recognizes only advisory compatibility, not production clearance.
It does not substitute for an independently verified live preflight and does
not authenticate an operator-supplied JSON report as current. It labels
manual-server standard port observations as listener candidates, not a verified
engine port configuration. A missing nft executable is not proof of no kernel
firewall table. SSH and the actual local fallback endpoint must be verified
before applying any counter rules. No legacy configuration is adopted by
merely producing this output.

Next implementation gates: safe dependency/package and firewall checks,
engine and Nginx mapping, certificate renewal coordination, recovery and
rollback, quota choice, native counter-only dry-run, separate meter/header/
timer acceptance, optional quota enforcement. Existing CD4.5 activation
scripts and platform gates remain untouched; never bypass them on a host that
fails preflight. Existing account/profiles, binary versions, certificate
rotation and non-subscription Nginx directives remain protected. The intended
upgrade path is a compatible add-on, not a fresh VPN installation.

The package includes a cumulative CD4.5-to-CD4.7B1 Git patch. Review on a clean
exact-base checkout before considering application. No publication is part of
this candidate. The original CD4.7A fixture tests require the full CD4.5 source
tree to verify existing management-component bytes; the new planner fixtures
also run from the standalone bundle.
