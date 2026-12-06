# pre7 test report
Source ZIP SHA256: 64cf5a3383a52c9c69c12ae5669507cf5e6c013459a4e2fdd186bdc559b2846a
Base commit: 024ff3bdcad80f39707d9afc45b7ca3ca0f29fd1
Environment: Debian 13 container, not target Debian 12 host.
Executed: certificate suite 5/5; ML-KEM 1/1; installer metadata regression PASS; network suite 4/4 (both templates, missing/invalid modes, auto no-op, mocked explicit modes, conflict refusal and rollback); shell syntax PASS. No real host sysctl changes made. Pinned binary installer and lock hashes verified unchanged.
User-reported GCP evidence from earlier deployment: manual persistent BBR survived reboot; 8/8 latency tests; REALITY 3 MB in 21.753231 seconds (~1.103 Mbps), versus pooled CUBIC ~0.097 Mbps. This is not a live test of the new module. Scheduled certificate check succeeded without reissuance.
Pending: fresh Debian 12 live pre7 install, real module loading and rollback, failure injection across full installer, reboot persistence of new module, IPv4-only live acceptance, actual certificate renewal, sustained testing of every protocol. Conflict detection is conservative; explicit modes refuse existing managed files rather than adopting them. Abrupt power loss/SIGKILL recovery not guaranteed. No FQ replacement.
