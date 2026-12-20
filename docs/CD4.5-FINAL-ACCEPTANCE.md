# CD4.5 consolidated acceptance and source review

Date: 2026-12-19 (UTC and Asia/Shanghai). Base commit
35d13bdc9108a0de0920c34987d085d6d044c8c2, exact base tree
c2590425d9f10fb7daa8f278397f83579de15a2e. CD4.5 is optional tooling,
not an installed management-version bump; installed management remains CD3.3.8.
Default installer/upgrade behavior is unchanged.

## Operator-reported native evidence

| Gate | Oracle Linux 9 ARM64 | Debian 12 amd64 |
|---|---|---|
| CD3.3.8 native fixture regression | 200 passed | 203 passed |
| CD3.3.8 controlled management upgrade and idempotency | PASS; targeted metadata SELinux correction required | PASS |
| CD4.3.1 scheduled certificate check after upgrade | PASS | PASS |
| CD4.5.3B isolated native accounting | PASS | PASS |
| CD4.5.4A disposable systemd quota lifecycle | PASS | PASS |
| CD4.5.5A production accounting preflight | PASS | PASS |
| Accounting pilot, real traffic, three HTTPS headers | PASS | PASS |
| Natural scheduled sample and publication | PASS | PASS |
| Corrected quota readiness (A2) | PASS | PASS |
| Explicit quota activation and natural below-allowance reconciliation | PASS; armed, not blocked | PASS; armed, not blocked |
| Post-activation eight protocols and Shadowsocks UDP relay | PASS | PASS |

The isolated accounting test used actual nftables, disconnected network
namespaces, native TCP/UDP traffic, a synthetic earlier firewall drop,
and TLS GET/HEAD verification. The real disposable systemd lifecycle
covered blocking, interrupted stop/resume recovery, eligibility, synthetic
UTC rollover and cleanup. Production pilots verified unchanged engine,
Nginx master and SSH PIDs, protected runtime files and pre-existing firewall
rules. Nginx header publication deliberately reloads workers. The original
deployment identities (pre9.3 and pre9) were preserved. Original manually
configured Debian DNS and BBR policy were preserved.

Readiness initially refused missing systemd show stop-hook properties and
the legacy 0600 engine unit mode. The corrected A2 gate requires affirmative
typed empty D-Bus arrays and permits only reviewed root-owned 0600/0644 unit
modes. Debian activation safely refused an imminent sample before mutation;
the verified retry passed. Debian post-activation audit likewise returned
PENDING once, then passed after natural execution.

## Final live observations, 2026-12-19

| Quantity | Oracle | Debian |
|---|---:|---:|
| Configured monthly bytes | 10,000,000,000,000 | 7,000,000,000,000 |
| Last verified natural reconciliation (UTC) | 14:55:00 | 15:15:00 |
| Persisted upload + download bytes | 15,071,209 | 1,350,721,138 |
| Published upload + download bytes | 14,968,058 | 1,290,346,366 |
| Projected native bytes after client test | 15,245,545 | 1,362,218,522 |
| Projected increase during client test | 164,915 | 553,479 |
| Block or resume journal | absent | absent |

These are sanitized operator-reported point-in-time observations, not
fresh measurements by the consolidation environment. Background traffic
may contribute to the observed increases. All three canonical protected
subscriptions passed unchanged body/checksum and exact metadata tests,
including unauthorized 404 without usage header. All eight isolated
Mihomo nodes and Shadowsocks UDP relay passed; the existing client profile
and system proxy remained unchanged. The Oracle operator also confirmed
the subscription feature worked. UI behavior in every supported client
has not been independently verified.

## Accounting contract and remaining gates

Monthly decimal bytes count upload plus download on selected client-facing
VPN ports, including transport overhead and potentially unauthenticated
attempts. This is neither authenticated per-user usage nor provider billing.
The Oracle provider allowance is outbound and account-wide; this meter's
scope differs. Do not infer free provider headroom from this display.
The five-minute sampler is not a hard byte cap; publication is hourly at
minute 07 UTC. Client refresh is required to see published updates. Usage
before initialization is not reconstructed. Next monthly reset is 2027-01-01
00:00 UTC (08:00 Asia/Shanghai). Only eligible toolkit-stopped engines
are intended to resume; SSH and subscription HTTPS remain available.

Production threshold exhaustion, actual UTC rollover, reboot recovery
(including blocked reboot), recovery restore, and actual new ACME certificate
issuance are **not yet demonstrated**. Do not force production exhaustion,
change the clock, lower quota for testing, or manually stop/restart the
required meter service. Its dependency can stop/restart VPN engines.
The backups were verified structurally and by checksum; restoration was not
rehearsed. CD3.3.8 fresh installation acceptance on a clean Oracle VPS
remains open. The historic metadata SELinux issue was corrected on the host,
not in the base management upgrader by this tooling release.

## Consolidated source verification

The final review tree combines the original CD4.5 patch and all twenty
subsequent native/rollout integration patches, then updates documentation
and test-driver integration. In the unprivileged Debian 13 amd64 review
environment, 235 selected runtime/tool fixtures and 265 harness fixtures
passed (500 tests across 31 runs). Bootstrap, installer metadata and pre9
CLI shell checks passed; Bash syntax and 74 Python files compiled. This
is not the complete QR-dependent suite: qrencode and zbarimg were absent.
The native selected Oracle and full Debian fixture gates were subsequently
completed with the R1 correction, as recorded below. No package or service
operation was needed.

### Consolidated native regression correction (R1)

On 2026-12-19 the operator reported the initial reviewed source tree
`7aadd75dbdc3f25c938dbd116336eed40e3927b1` passed all 503 Python cases
on Debian 12 amd64 (Python 3.11). Oracle Linux 9 aarch64 (Python 3.9)
passed its 235 selected core/tool cases and then stopped in the first
13-case harness suite at `test_scope` (248 cases executed, one error).
Both hosts reported unchanged production service states and PIDs.

The cause was the unprivileged Debian activation fixture assuming
the newer `platform.freedesktop_os_release` attribute exists on the Oracle
interpreter. Removing that attribute on the review interpreter reproduced
the failure. R1 creates the mock when the attribute is absent, without
changing the production activation function or platform requirements.
All 265 harness tests passed locally both normally and with the newer
API deliberately removed from the interpreter in each test process. This
simulation is not native Python 3.9 execution. The retry runner verified
the hash of the original native Oracle log and confirmed the absent
attribute in the actual traceback before applying the R1 mock correction.
This revision makes no changes to runtime scripts, pinned harness payloads,
systemd units, or live production state.

### Final R1 native regression — 2026-12-20 (Asia/Shanghai)

The operator reported that both native runs passed against the exact
corrected staged source tree:

    a8de64d903632118410a76f553b70d45226fb52d

Tested archive: `vpn-install-script-v0.1.0-pre10-phase-cd4.5-final-r1-source.zip`.
SHA-256:

    3c85dc573e93e92e7f30f16050f80e077fef3c6f77e546edf020de238734ad78

| Native platform | Python | Python cases | Clean suite runs | Result |
|---|---|---:|---:|---|
| Oracle Linux 9.8 aarch64, selected fixture suite | 3.9.25 | 500/500 | 31/31 | PASS |
| Debian 12 amd64, full fixture suite including QR | 3.11.2 | 503/503 | 30/30 | PASS |
| Combined | | 1,003/1,003 | 61/61 | PASS |

Both test runners exited with status zero; the reported exact test counts
and clean suite counts confirmed no unittest skips. The verified archive
contained 192 manifest entries. Both hosts passed their production service
baseline comparison, including engine, Nginx and SSH PIDs and active/enabled
timer states. The Debian fixtures ran as nobody and the Oracle fixtures
ran as its ordinary SSH user; no production installation, restart, package,
firewall, renewal or quota operation was requested. The fixture messages
about quota blocks, resumes, backups and reloads do not describe new live
production mutations. Local evidence checksum checks also passed.

This acceptance record is a documentation-only addition after native
execution: all executable source, test code, configuration, lock files,
units and other non-documentation bytes remain identical to the tested
R1 tree. The original R1 archive and the prior pilot archive remain
immutable. Results establish native selected/full fixture compatibility;
they do not independently demonstrate real production quota exhaustion,
UTC rollover, reboot/restore or new certificate issuance.

The original CD4.5 archive used by operator validation remains immutable:

    vpn-install-script-v0.1.0-pre10-phase-cd4.5.zip
    4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b

Its original tracked payload files compare byte-identically to the
consolidated stage except README, changelog, two documentation reports and
two fixture test drivers. The phased wrappers deliberately pin the original
archive; a separately packaged consolidated source ZIP is not a substitute.
Keep pinned supplemental harnesses or pass documented path overrides.
The new tree contains the audit, validation, recovery, release verification,
traffic and quota utilities, runner scripts, and regression fixtures.
Private evidence logs, SSH aliases, recovery archives, provider addresses,
credentials and subscription URLs must stay outside version control.
One-off host-specific shell snippets are represented by reusable reviewed
utilities and documented workflows rather than copied with private values.

Git review must be performed in a separate worktree against the exact
published CD3.3.8 base. Commit, push, PR, merge and release publication
are separate operator-confirmed steps; this report is not evidence of
a GitHub commit or publication.
