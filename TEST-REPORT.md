# pre7 test report
Source ZIP SHA256: 64cf5a3383a52c9c69c12ae5669507cf5e6c013459a4e2fdd186bdc559b2846a
Base commit: 024ff3bdcad80f39707d9afc45b7ca3ca0f29fd1
Environment: Debian 13 container, not target Debian 12 host.
Executed: certificate suite 5/5; ML-KEM 1/1; installer metadata regression PASS; network suite 4/4 (both templates, missing/invalid modes, auto no-op, mocked explicit modes, conflict refusal and rollback); shell syntax PASS. No real host sysctl changes made. Pinned binary installer and lock hashes verified unchanged.
User-reported GCP evidence from earlier deployment: manual persistent BBR survived reboot; 8/8 latency tests; REALITY 3 MB in 21.753231 seconds (~1.103 Mbps), versus pooled CUBIC ~0.097 Mbps. This is not a live test of the new module. Scheduled certificate check succeeded without reissuance.
Pending: fresh Debian 12 live pre7 install, real module loading and rollback, failure injection across full installer, reboot persistence of new module, IPv4-only live acceptance, actual certificate renewal, sustained testing of every protocol. Conflict detection is conservative; explicit modes refuse existing managed files rather than adopting them. Abrupt power loss/SIGKILL recovery not guaranteed. No FQ replacement.


## Cross-platform release candidate verification

Regression-tested implementation commit:
`1af3abaf19e62748cb50b9375042fc95d48970e8`

### Test environments

- macOS x86_64:
  Python 3.13.2, OpenSSL 4.1.0, Bash 3.2.57.
- Google Cloud Debian 12 amd64:
  Python 3.11.2, OpenSSL 3.0.22, Bash 5.2.15, jq 1.6.

### Actual regression results

| Test suite | macOS | Debian 12 |
|---|---|---|
| Certificate automation | 5/5 PASS | 5/5 PASS |
| Mihomo ML-KEM | 1/1 PASS | 1/1 PASS |
| Network optimization | 4/4 PASS | 4/4 PASS |
| Binary installer metadata | PASS | PASS |
| Shell syntax | PASS | PASS |
| Git whitespace validation | PASS | PASS |
| Installer CLI help | PASS | PASS |
| Protected component checksums | PASS | PASS |

Total Python regression test executions: 20.
Failed Python tests: 0.

The network optimization tests use simulated system commands
and temporary configuration directories.

### Existing GCP deployment preservation

Before and after regression testing:

- TCP congestion control: bbr.
- Default queue discipline: fq_codel.
- Xray: active.
- sing-box: active.
- nginx: active.
- vpn-cert-renew.timer: active.
- Source working tree: clean.

No production VPN reinstallation, reboot or network
configuration changes were performed.

### Previously verified operational evidence

Manual BBR configuration on GCP was verified through
comparative throughput testing and a successful reboot.

This operational evidence supports the optimization choice
but does not constitute live validation of the new
automated pre7 network optimization module.

### Outstanding validation

- Fresh end-to-end pre7 installation on Debian 12.
- Automated BBR application on a real host.
- Automated persistence after reboot.
- Real-host installer failure and rollback.
- Full idempotency of explicit network optimization modes.
- Live IPv4-only deployment.
- Actual certificate renewal and redeployment.

Release classification: pre-release.
