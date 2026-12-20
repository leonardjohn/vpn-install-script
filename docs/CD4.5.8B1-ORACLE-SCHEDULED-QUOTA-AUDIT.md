# CD4.5.8B1 — Oracle armed-quota acceptance

## Operator-reported preceding gate (2026-12-19)

CD4.5.8B passed on Oracle Linux 9 ARM64. The 10,000,000,000,000-byte
monthly VPN-port allowance was armed using the exact released quota policy
and owned engine drop-ins. At acceptance, persisted and projected usage
were both 14,977,680 bytes. Existing current-month usage, engines, Nginx,
SSH, certificate timer, original unit fragments, protected runtime and
existing firewall tables were unchanged; SELinux remained Enforcing.
No block or resume journal existed. The root-only recovery archive was
checksum- and structure-verified, not restored. RackNerd remained
display-only. These are operator-reported native observations, not results
of fixture tests in this source review.

## Scope

The new audit requires the immutable CD4.5 archive plus exact independently
pinned preceding validation harnesses and the private successful activation
evidence directory. It checks a naturally scheduled sample strictly after
activation, successful service exit, and the exact released below-allowance
reconciliation journal message from the root-owned sample service within the
matching invocation time window and boot. Journal absence or ambiguity is
not treated as success. It validates native counter continuity, persisted
accounting, allowance, loaded units, engine drop-ins/dependencies, no
marker or resume journal, stable production service PIDs, protected files,
certificate and SELinux. It verifies canonical token-protected HTTPS GET
and HEAD for all three profiles, exact bodies, wrong-token and root 404.
Usage headers may have advanced only following natural publication. The
original header baseline is read from the verified private recovery archive
in memory; no archive extraction or secret output is performed.

The Mac runner performs this audit before and after an isolated real client
test covering all eight protocols and Shadowsocks UDP relay. Public HTTPS
must return the configured allowance and the exact profile body checksum.
The projected native usage must advance across the test; concurrent
background traffic can contribute, so this is not per-client attribution.

Use the generic runner from an ordinary Mac account with the exact prior
inputs (or equivalent explicit input paths specified by its environment
variables), the original immutable archive, and the existing Mihomo core:

    bash tools/validation/run-quota-oracle-scheduled-audit-mac.sh \
      oracle-alias:sudo:external-nic 10000000000000 \
      /root/vpn-cd458b-ACTIVATION_ID subscription.example.net vpn.example.net 192.0.2.10

Confirm TEST ORACLE ARMED QUOTA only after checking targets and allowing
at least one naturally scheduled sample. A PENDING result permits repeating
this read-only audit after the next timer/lock; a REVIEW result requires
inspection. Do not rerun activation or manually stop/restart the required
meter service: the engine dependency can propagate these operations.
No service operation, policy edit, quota test exhaustion, clock edit,
firewall change, accounting reset or other host rollout is performed here.
Local and remote staging/evidence writes and small client traffic are
expected.

The actual production block, actual next-UTC-month resume, boot/reboot
recovery and provider billing correspondence remain unverified. Prior
isolated native disposable systemd quota lifecycle tests did pass, including
synthetic month rollover. Sampled quota is not a hard provider billing
limit; traffic between samples can overshoot. The source fixture tests
are not a replacement for native acceptance.

## Operator-reported native result (2026-12-19)

CD4.5.8B1 PASS. Both read-only audits confirmed the 14:55 UTC scheduled
below-allowance reconciliation, exact loaded policy and gates, unchanged
production service PIDs/credentials/configuration/certificate/firewall,
native meter continuity and no quota block/resume journal. Public HTTPS
for all three profiles, exact usage metadata, all eight VPN nodes and
Shadowsocks UDP relay passed. Published usage 14,968,058 bytes; persisted
sample 15,071,209 bytes; projected native bytes increased from 15,080,630
to 15,245,545 (+164,915, potentially including background traffic).
No forced quota exhaustion or actual rollover was performed.
