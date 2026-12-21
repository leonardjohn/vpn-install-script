# CD4.9B — Debian 13 combined fresh deployment candidate

> Historical scope: [CD4.9C](CD4.9C-ORACLE9.md) adds the narrow Oracle Linux 9 ARM64 combined candidate; native acceptance remains deferred.

Published baseline: `dc31926c313ce1784a67a6f32c37209b396a23df`,
tree `a370de345e5b9f6492fdeb4cb7e4e8cb8dd4c111`. CD4.9A candidate
tree `f26f57b242a22a230dce229e3b1d9b7bdf21b917` is not published.
The cumulative patch starts at the published baseline and includes
CD4.9A and CD4.9B.

## Support boundaries

| Host or mode | Combined fresh install |
|---|---|
| Debian 12 x86_64 | CD4.9A candidate retained |
| Debian 13 x86_64 | CD4.9B candidate |
| Oracle Linux 9 aarch64 | Not yet integrated; original core path retained |
| Other OS/architecture, IPv4-only, custom ports | Refused by combined frontend |
| Existing managed or legacy deployment | Not a fresh target; do not run |

Both Debian branches remain **native acceptance pending**. Existing
Debian 13 live traffic management was verified on an existing legacy
VMISS layout; that does not prove fresh native Debian 13 deployment.
The operator deferred native testing, and no spare host was used.

## Same user interface for both Debian versions

Use the same package on a future disposable target:

```bash
bash install-vpn.sh --platform-check
sudo bash install-vpn.sh --check
sudo bash install-vpn.sh
```

The last two commands prompt for the same user-owned DNS zone, distinct
hostnames, protected token file and explicit billing policy. The first
only detects platform eligibility. Neither detection nor initial check
proves actual installation. The final interactive command requires
typing INSTALL after review. Unattended private config:

```bash
sudo bash install-vpn.sh --config /root/server-cd49a.env \
  --quota-bytes 1500000000000 --reset-day 20 --timezone Etc/GMT-8 --check
```

Change the example quota/date to the provider's real terms and use an
explicit IANA timezone. After reviewing the check on a disposable host,
the confirmed form substitutes `--confirm-install` for `--check`.
The neutral template `config/server-cd49a.env.example` remains valid
on both platforms; copy it outside the repository as root-owned mode
0600 and replace the example zone and hostnames. See
[CD4.9A's full workflow and prerequisites](CD4.9A-ONE-CLICK.md), treating
its original Debian-12-only platform restriction as historical.

Pre-existing DNS-only A records, a protected Cloudflare token file,
Python 3, SSH and independent console access remain prerequisites.
Provider firewall and host firewall policies are not changed. Existing
CD4.7 counter-only traffic and publish transaction gates remain strict:
no existing VPN/web deployment or nft userspace/config, nf_tables
iptables/ip6tables, no conflicting firewall units, and the exact clean
three-package APT simulation (libjansson4, libnftables1, nftables).
Other valid clean images may be refused. Do not uninstall or disable
firewall packages to force acceptance.

## Implementation and compatibility

The Debian 13 platform adapter selects amd64 pinned binaries,
www-data, Debian Nginx paths and system CA bundle. A fresh Debian 13
core install is gated behind the combined frontend's explicit internal
opt-in; the older standalone fresh coordinator still refuses Debian 13
without that option. The historical bootstrap and management upgrader
are not extended to Debian 13.

The original reviewed certificate helper is unchanged in the
repository. On the authorized fresh Debian 13 path only, a new staging
helper verifies its full historical source SHA-256, replaces exactly
the Debian 12 CA-bundle OS comparison with Debian 13, verifies the
resulting known SHA-256, and atomically stages the resulting helper
at the new protected deployment path. The system trust bundle and
all certificate verification checks remain unchanged. The new
metadata identifies the management components as
`0.1.0-pre10-phase-cd4.9.2`; original deployment version remains
`0.1.0-pre9.3`. Debian 12 and Oracle retain their prior identity.
The old source is still available byte-identically for historical
upgrade and existing deployment compatibility.

The local Debian 13 preparation adapter recognizes this new identity
only after checking all four exact component bytes, metadata, canonical
configuration/subscription paths and certificate pointer. It removes
only the old audit's expected identity-not-verified finding, preserving
all other errors, listener and package checks. The planner additionally
requires both local fresh flags and the specific Debian 13 managed
identity; the fleet policy parser cannot supply these flags. Legacy
Debian 13 layout cannot satisfy this fresh adapter. Public historic
audit commands retain their older identity vocabulary and may report
the new core as unverified; they are not the CD4.9B native gate.

The native CD4.7 counter and publisher files, units,
installed-runtime hashes, CD4.5 enforcement, and unified traffic
controller bytes are unchanged. Native toolkit accounting is not
provider billing; quota enforcement is **not** authorized in CD4.9B.
Existing VPS configurations and traffic ledgers are not modified by
this source candidate.

Final report schema is `cd4.9b-deploy-v1`. Core, meter and publisher
retain separate recovery boundaries. On incomplete reports retain the
native logs/backups, inspect before retrying, and never repeat a fresh
deployment over partial or existing state. No whole-machine rollback
or automatic resume is claimed.

## Native acceptance checklist (deferred)

For each Debian version, use a separate new/disposable target:

1. Verify archive checksum; run platform-check and initial check.
2. Verify DNS-only resolution, token scope, firewall and SSH/console.
3. Confirm installation only on that target. Preserve phase reports
   and the final `complete` value. Verify component variant on Debian 13.
4. Run `sudo vpnctl health`, `sudo vpnctl traffic status` and
   `sudo vpnctl traffic publication-status`.
5. Check real client connections, upload/download growth, header and
   displayed bandwidth. Verify a separately confirmed reset and archive.
6. Check certificate renewal, billing-boundary behavior and reboot,
   with independently recoverable backups. Test realistic failure and
   recovery on a disposable machine. No production quota exhaustion.

## Offline validation

```bash
bash tests/run-cd49b-tests.sh
```

The test runner does not perform native installation, issue live ACME
certificates, modify services or apply nft rules. Certificate-specific
fixtures exercise local certificate verification with temporary data.
A passing fixture suite is not native acceptance. Oracle combined
integration and the combined IPv4-only flow remain later work.
