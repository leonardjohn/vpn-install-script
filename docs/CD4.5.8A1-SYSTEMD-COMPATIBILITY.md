# CD4.5.8A1 — systemd readiness compatibility correction

Operator-reported CD4.5.8A verified the exact archive, three installed traffic modules and five loaded traffic units on both targets, then refused readiness because a requested systemd property was absent. No quota activation or production change was performed. Follow-up diagnostic on Oracle Linux 9 ARM64 (systemd 252-67.0.2.el9_8.6) and Debian 12 AMD64 (systemd 252.39-1~deb12u2) established that both engine units expose all required ordinary properties and empty reverse dependencies and OnFailure/OnSuccess properties, but systemctl show omits ExecStop and ExecStopPost. Missing output alone does not prove no executable commands exist.

Correction: query the documented systemd 252 D-Bus service properties using busctl's read-only GetUnit and get-property operations, verify the expected loaded service object path for each engine, and require an exact typed empty array (a(sasbttttuii) 0) for each of ExecStop and ExecStopPost. The checker only normalizes these two properties after affirmative evidence. It still requires every ordinary property, including reverse dependencies, and refuses duplicates, missing dependency fields, nonempty or malformed hook arrays, incorrect object paths, and failed D-Bus queries. It does not log stop command contents. Existing engine, ledger, timer, headroom, certificate, SELinux and protected-baseline checks are unchanged.

References (systemd v252):
- https://www.freedesktop.org/software/systemd/man/252/org.freedesktop.systemd1.html
- https://www.freedesktop.org/software/systemd/man/252/busctl.html

The corrected standalone launcher pins the new validation script and retains the same immutable ZIP and earlier preflight/pilot dependencies. Use the same alias/mode/interface and allowance arguments as CD4.5.8A. Native evidence of successful D-Bus array reads and complete readiness remains pending. The audit still stages private scripts and saves logs only, without changing accounting configuration, service state, firewall or quota. Do not enable quota until both hosts pass and the distinct activation gate is accepted.
