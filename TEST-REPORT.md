# v0.1.0-pre6.1 test report

## New ML-KEM compatibility regression

- Mihomo REALITY rendering now emits `reality-opts.support-x25519mlkem768: true`.
- Automated regression coverage checks both domain and IPv4-only examples, all eight Mihomo nodes, the REALITY public key and short ID, Chrome fingerprint, TLS verification settings, and the eight Shadowrocket / five v2rayNG URI counts.
- Existing configuration-rendering tests also assert the ML-KEM flag and credential consistency.
- The live client evidence supplied by the user: Clash Verge v2.5.10 with Mihomo v1.19.34; after manually adding this flag, REALITY passed three consecutive delay checks (202 ms, 1443 ms, 182 ms), and all eight nodes returned delay values in all three screenshots. This is user-observed client evidence, not a fresh automated client run from this package.

## Regression and preservation checks

- Pinned `scripts/install-pinned-binaries.sh` and `locks/binaries.env` are byte-for-byte identical to the supplied source ZIP.
- `python3 tests/test-mihomo-mlkem.py`: PASS (domain and IPv4-only profile generation).
- `python3 tests/test-certificates.py`: PASS (5 tests, including renderer/configuration and mocked certificate rollback).
- `bash tests/test-installer-metadata.sh`: PASS (compact asset extraction; missing/duplicate asset rejection).
- `bash -n` across every shell script: PASS.
- `systemd-analyze calendar '*-*-* 00,06,12,18:00:00'`: PASS.
- `cmp` against the supplied source ZIP for `scripts/install-pinned-binaries.sh` and `locks/binaries.env`: PASS (byte-for-byte identical).

## Limits

No live RackNerd or VMISS changes were made. No GitHub repository push was performed. Live Cloudflare/Let's Encrypt paths, due renewal, service-failure rollback on a real VPS, sustained throughput, and Shadowrocket/v2rayNG client tests remain outside this offline package test.

## Reproduce

```bash
python3 tests/test-mihomo-mlkem.py
python3 tests/test-certificates.py
bash tests/test-installer-metadata.sh
find . -name '*.sh' -exec bash -n {} \;
```
