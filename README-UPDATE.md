# CD3.3.8 corrective candidate

A CD3.3.7 Oracle deployment passed all eight client protocols and the Shadowsocks UDP relay after a verified manual executable-label repair. Leave working production services untouched. The correction is included in future fresh-install paths; a management-only upgrade does not apply the installer fix and is unnecessary for these already-working services.

## What changed

On Oracle with SELinux enabled, the two approved executable paths are checked for safe metadata and the installed policy default bin_t. If the current type differs, restorecon is applied only to that exact path; the type is read back before continuing. A custom default type or a missing utility fails closed. SELinux stays in the operator's existing mode. The installer validates the pinned versions and ELF architecture for pre-existing engines; the standalone installer additionally verifies the official downloaded archive digests before placement. This does not retrospectively establish cryptographic provenance of every preexisting binary.

The fresh installer now observes the three daemons over 15 seconds (four samples) and validates the complete configured listener plan before recording success. A failure invokes the existing rollback rather than writing success while an engine is failing or auto-restarting. Rollback may retain packages, service accounts, verified binary pairs with corrected policy-default labels, and external certificate issuance effects. The observation window demonstrates startup stability only, not indefinite availability.

Run unprivileged fixture tests on the exact verified archive. See docs/CD3.3.8-VERIFICATION.md. Do not use the existing active deployments for a fresh-install test. Prior Oracle Nginx retry and HTTP port selection safeguards are retained.

---

# CD3.3.7 Oracle installation candidate

Run the fixture checks in docs/CD3.3.8-VERIFICATION.md first. A successful regression does not imply permission to take a service offline.

## Oracle port selection

The observed policy has both http_port_t on TCP 8448 and 9000 and a generic unreserved_port_t pool on 1024-32767. The parser excludes just that generic pool from its ownership set. It retains service-specific ranges, exact unreserved assignments, and unknown ranges, rejecting conflicts. It checks both the subscription listener and the local fallback when applicable. Only an available subscription port can receive a new exact HTTP rule. The fallback must already be labelled for HTTP if SELinux is enabled.

Use both of these settings together in an explicit Oracle domain configuration for the reviewed host:

    REALITY_TARGET=127.0.0.1:9000
    FALLBACK_PORT=9000

Keep SUBSCRIPTION_PORT=8448. The fallback stays on loopback. Do not open 9000 externally or reassign TCP 9443, which belongs to pki_ca_port_t on the inspected server. The shared example is a Debian/RackNerd template. Supply the correct per-instance hostnames before any deployment. Registration ownership was confirmed for the inspected Oracle host. Reuse the existing registration with a reviewed config. No re-registration or marker repair is needed.

## Controlled retry

Regular installation still declines active Nginx. The optional --resume-oracle-nginx argument is accepted only after --config PATH on Oracle. This is a real installation option and requires a maintenance window. It requires an active, disabled vendor unit with no drop-ins, a root-owned 0600 toolkit baseline containing only nginx.conf, a matching vendor RPM file digest and empty configuration include directories. It never approves an unknown, modified or enabled service. Check for unrelated web traffic or custom web content separately. These safeguards cannot establish that no one depends on the service.

After state capture and rollback registration, the option stops Nginx and checks that port 80 became free. Failed setup attempts restoration to active and disabled. Success enables Nginx as part of the deployment. Later installation includes package operations, ACME DNS-01, service startup, credential generation, SELinux file contexts and the configured network policy. Existing installer rollback can leave packages, service accounts, approved binaries and external certificate issuance effects. Keep a verified recovery copy and independent console access. No firewall changes are implemented.
