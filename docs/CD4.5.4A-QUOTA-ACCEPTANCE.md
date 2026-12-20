# CD4.5.4A — native disposable quota lifecycle gate

## Scope and evidence

This is a validation-only overlay for the exact CD4.5 candidate ZIP
(SHA-256 4423d908cfc89e03af7d76e3303b00dd2b3a4c589b24b53bc3352d45e2bd6d3b).
It does not change runtime payloads, replace the ZIP, or install the add-on.

Operator-reported CD4.5.3B evidence: both Oracle Linux 9.8 ARM64 (nft 1.0.9)
and Debian 12 amd64 (nft 1.0.6) passed isolated native tests of the
six TCP and three UDP listener combinations, excluded ports/upstream/loopback,
earlier firewall drops, ledger and discontinuity handling, TLS validation,
the three subscription response headers, unchanged subscription bodies,
404 behavior, counter ownership, and simulated quota decisions.
All pre/post production checks passed. Evidence collected with checksums:
CD4.5.3B-NATIVE.Suc0JHLK. This evidence is operator-reported, not a
new execution in the build environment.

## Running the next native gate

Download the separately checksummed standalone delivery. Leave the original
verified ZIP next to the launcher. From the Mac terminal run:

```sh
cd "$HOME/Downloads"
shasum -a 256 -c SHA256SUMS-CD4.5.4A.txt
bash CD4.5.4A-RUN-QUOTA-NATIVE.sh oracle-host:sudo debian-host:root
```

The launcher pins both the ZIP and the Python driver and requires the
interactive phrase TEST DISPOSABLE QUOTA UNITS before upload. Within source
the equivalent launcher is tools/validation/run-quota-native-mac.sh; set
VPN_QUOTA_TEST_ARCHIVE to the exact original CD4.5 ZIP if it is stored
elsewhere. It stops at the first native worker failure; review the evidence
before retrying. For the sudo target prior passwordless sudo access is required.

## What actually changes

The host systemd manager is used, not a private systemd instance. Temporary
randomly named files are created under /etc/systemd/system, enabled via a
unique lab target (not connected to boot targets), started, stopped and
removed with daemon-reload. The dummy engines run isolated sleep processes
as nobody, with PrivateNetwork and other restrictions; the meter is a no-op
oneshot and timers are long-delay no-ops. The lab target is never started.
No legitimate host unit is started, stopped, disabled, or reloaded. A
daemon-reload does reread host unit metadata: run only outside other systemd
maintenance. Cleanup removes only recorded lab units and owned drop-ins;
if cleanup cannot be confirmed, do not rerun. Retain the printed random lab
prefix and evidence for targeted review. Forced power loss or SIGKILL may
leave disposable files, so absence is verified before PASS.

The exact archive-pinned usage.py and quota.py execute with data directories,
unit names, meter aliases, and time redirected. The adapter checks the full
systemctl argument list; actual nft accounting/publication is prohibited.
The test uses a fake ledger and simulated UTC month boundaries, not live
traffic or a clock change. It checks true persistent enablement, real
service start/stop behavior at equality, rejection under certificate lock
and stale sample, marker-based start rejection, stop and start recovery with
injected exceptions, next-month resume eligibility, prior inactive units,
operator-disabled units, explicit raised-quota release, meter dependency,
disable behavior, a sentinel PID, and complete cleanup. The original quota
module's printed Xray/sing-box text refers to redirected dummy services in
this test. Before/after comparison includes actual VPN/Nginx/renewal/SSH
unit state and PIDs, static firewall, interfaces, production Nginx and quota
drop-in fingerprints, and add-on paths. Private uploaded copies may remain
under the printed upload/staging paths; they contain the public release
source and test code only, not deployment credentials.

## Local tests and remaining gates

13 unprivileged harness guard unit tests passed, along with syntax checks,
exact pinned ZIP module extraction, and integration patch applicability.
Use python3 -B tools/validation/test-quota-native-harness.py to repeat.
No root systemd runtime test was executed in the build environment.
Native CD4.5.4A is pending on both VPSs. The test is not a real production
quota activation, a reboot test, actual elapsed-month rollover, actual
production traffic measurement, production header deployment, or live
client UI acceptance. Actual stop/resume of production engines deliberately
remains untested. Do not activate enforcement until later explicit gates
and user-selected per-VPS allowances. The accounting is client-facing port
transport bytes (including protocol overhead/untrusted attempts), not
authenticated payload-only or provider billing data; sampling can permit
overshoot. IPv6 coverage, live service installation/reboot persistence and
production SELinux contexts still need their own checks.
