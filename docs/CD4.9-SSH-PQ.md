# CD4.9 + SSH-PQ1.1 — optional post-quantum SSH integration

## Scope and provenance

Add the already accepted SSH-PQ1.1 fleet checker and optional server CLI to
the exact CD4.9 consolidated source tree
`bb481d3932d70caa7feb386fe090b4236c119971`
(commit reported by operator: `35391fd7a5fced350583e22222d02338ebdf0e6c`).

The verified source baseline retains all CD4.9 domain/IPv4 support,
Debian 12/13 AMD64 and Oracle Linux 9 ARM64 candidate paths, fresh-only
gates, native meter/publisher interfaces and existing billing/renewal
mechanisms. This integration does not advance the core deployment or
management version, publish to GitHub, or install anything on live hosts.

The SSH helper, fleet checker, compatible legacy wrapper and CLI
installer are exactly the bytes tested in SSH-PQ1.1. The current
CD4.9 wrapper's original hash matches the known CD4.8B variant, so the
accepted current-wrapper payload can also be used without overwriting
legacy commands with newer traffic commands.

## Command overview

From the Mac or a Linux operator computer with Python 3 and OpenSSH:

```bash
bash vpn-toolkit.sh --ssh-check SSH_ALIAS [SSH_ALIAS ...]
# Equivalent repository-local command:
bash scripts/vpn-fleet ssh-check SSH_ALIAS [SSH_ALIAS ...]
```

This opens new non-multiplexed connections, verifies existing host keys,
requires public-key auth, runs only true remotely and reports the actual
negotiated KEX and exit status in JSON. It does not install remote helpers
or change security settings. Use already trusted aliases and available SSH
credentials; unknown host keys or failed authentication refuse rather than
bypass verification. Acceptable interoperable algorithms:
`mlkem768x25519-sha256`, `sntrup761x25519-sha512`,
`sntrup761x25519-sha512@openssh.com`. Classical-only connections fail the
fleet check even if authentication succeeds. Older clients may still
negotiate classical algorithms because fallback is intentionally preserved.

On a compatible managed server with the optional helper installed, as root
(prefix with sudo when needed):

```bash
/usr/local/bin/vpnctl ssh status
/usr/local/bin/vpnctl ssh check
/usr/local/bin/vpnctl health
```

The server status is an effective on-disk global SSH configuration report,
not evidence of a live negotiated connection. The independent fleet
command provides live proof. Health reports SSH configuration advisory
results while retaining the existing core-health exit-code contract.
Fresh installers stage the private helper and wrapper; they do not invoke
enable, restore, reload SSH, or change keys or authentication.

Standalone server status without a Toolkit wrapper:

```bash
sudo /usr/bin/python3 -I -B scripts/ssh_pq.py status
sudo /usr/bin/python3 -I -B scripts/ssh_pq.py check
```

Supported server-side platform detection: Debian 12, Debian 13 and
Oracle Linux 9. A server must have standard SSH unit, root-controlled
paths and a working native SSH server. There is no need to install the
Toolkit solely to query a standalone host.

## Existing CLI-only integration: optional and explicitly authorized

Do not run a fresh core or combined installer on an existing deployment.
Use the exact legacy/current wrapper compatibility installer instead.
Extract verified source privately on the server and, as root:

```bash
/usr/bin/python3 -I -B tools/lifecycle/install_ssh_cli.py --preflight
# Only after confirming the known compatible wrapper and approval:
/usr/bin/python3 -I -B tools/lifecycle/install_ssh_cli.py --confirm-install
```

The first command is read-only. The second requires the known absolute
Toolkit symlink, exact original/candidate wrapper and helper bytes,
safe ownership/modes and an atomic private backup. Unknown/custom wrappers,
absence of Toolkit, conflict or damaged files refuse. Already installed
matching payloads produce a no-change success. The CD3.3.8 variant does
not introduce the newer traffic helper or commands.

| Variant | Original wrapper SHA-256 | Enhanced wrapper SHA-256 |
|---|---|---|
| CD3.3.8 | 89dda99a56c0d16766b02f6d364fe55b38374c99bbc95a7d4f4c74940786fafc | 594b6d3ce331be032d83af7f4f1ca142d6c9b982af255e0f7ffebe55624f690e |
| CD4.8B/CD4.9 | 99d0246600e3a73460dc1763323b4cf2f5daed954ee011b9f3f3ec94c7a480b5 | a105db5adf6f0c4d2f40c691ea0a710ec496a2ec139ad257d36fd401b12855aa |

The installer reports a per-host private wrapper backup path; retain it.
An explicit CLI-only recovery (use that host's exact printed path):

```bash
/usr/bin/python3 -I -B tools/lifecycle/install_ssh_cli.py \
    --restore-cli /root/ssh-pq-cli-backup-ACTUAL_SUFFIX --confirm-restore
```

CLI recovery restores the exact recognized original wrapper and retains
the matching helper. It does not alter SSH policy or reload services.
Detected installer failures attempt restoration only if the candidate
bytes match; a staged helper and private backup may remain. Stop and
inspect the reported path if recovery is incomplete. Check before/after
management version, effective SSH settings, VPN health, service process
identity and live KEX. On SELinux-enabled Oracle verify the unchanged
enforcement mode and expected installed file labels.

## Optional SSH policy mutation (separate from installing CLI)

Already compliant systems must not be changed merely for uniformity.
Only a noncompliant, explicitly authorized supported server with working
recovery console and a second SSH session is eligible:

```bash
sudo /usr/local/bin/vpnctl ssh pq enable --confirm-enable
sudo /usr/local/bin/vpnctl ssh pq restore --confirm-restore
```

Enable adds supported hybrid algorithms while preserving the existing
classical fallback and all non-KEX effective settings. FIPS mutations,
unknown/conflicting managed files and unsafe/inactive configurations refuse.
Original source SSH configurations, host keys and authentication settings
are untouched. The dedicated managed file is
`/etc/ssh/sshd_config.d/49-vpn-toolkit-pq.conf`; the private transaction
record is under `/var/lib/vpn-ssh-pq`. The tool never adopts or removes a
manual Oracle drop-in. After validating native effective settings, only
the SSH unit is reloaded; a detected local failure rolls back owned
changes. Restore only operates against the exact recorded baseline;
configuration drift or unrecognized ownership refuses.

Keep the original session open until an independent live check passes.
There is no automatic timed recovery on connectivity loss. Inspect private
transaction records and use the console if recovery fails. Review the
explicitly pinned KEX list after future OpenSSH or system crypto-policy
updates. Never suppress the warning simply to obtain a passing result.

## Verification and acceptance scope

SSH-PQ1.1 was accepted by the operator on macOS Intel with three fresh
live connections (two ML-KEM, one SNTRUP761). CLI-only installation was
accepted on Debian 12 AMD64 and Oracle Linux 9.8 ARM64, preserving SSH
settings, management versions, service PIDs/restart counts and VPN health.
Oracle remained SELinux enforcing, installed contexts verified and the
manually configured PQ drop-in/system DEFAULT policy unchanged. A
standalone Debian 13 host was verified by live connection only; no
Toolkit installation was necessary there.

The CD4.9 integration preserves the accepted payload hashes. The new
combined-source fixture runner is:

```bash
bash tests/run-cd49-ssh-tests.sh
```

Run as an ordinary user on a development/test system. It runs the selected
CD4.9 regression, SSH-specific tests (including disposable loopback SSH
handshakes where supported) and source integration checks. Development verification: 565/565 cases passed (506 CD4.9, 53 SSH, 6 integration). Native fresh
CD4.9 installation for all six platform/address-mode combinations remains
pending, as does live policy enable/restore on a genuinely noncompliant
disposable host. Do not reinterpret successful CLI-only acceptance as
native fresh or mutation acceptance. No additional live changes are
required on the existing compliant fleet.

The source integration patch must be applied only to the exact CD4.9
source tree identified above. Review a separate Git branch before merging.
Do not apply the original SSH-PQ1/1.1 incremental patches to CD4.9, and
do not overlay a complete older candidate source ZIP onto CD4.9.
