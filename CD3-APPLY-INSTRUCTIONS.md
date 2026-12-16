# CD3 candidate apply and validation instructions

## Do not install this candidate on production yet

CD3 adds Oracle Linux 9 ARM64 fresh-install support, but native installation and SELinux runtime behavior have not yet been verified. The package is a development candidate.

## Verify the package

On your Mac, verify the SHA256 listed in `SHA256SUMS-CD3.txt` before extracting. Keep the original archive unchanged.

## Native Oracle fixture validation

Transfer the Oracle candidate ZIP to the Oracle Linux 9 ARM64 VPS, extract it into a user-owned directory, and run as the ordinary `opc` user:

```bash
unzip -q vpn-install-script-v0.1.0-pre10-phase-cd3-oracle9-aarch64.zip -d cd3
cd cd3/vpn-install-script-v0.1.0-pre10-phase-cd3-oracle9-aarch64
bash tests/run-oracle9-cd3-validation.sh
```

The runner checks the host platform, Bash/Python syntax and isolated fixture suites. It does not require sudo and does not install packages, alter `/etc`, change services/firewall rules or contact Cloudflare.

## QR encoder prerequisite

The production installer requires `qrencode`. If it is missing and is not available in the enabled Oracle repositories, the installer stops before package changes. It will not enable EPEL automatically. Review repository policy before enabling a trusted repository that provides `qrencode`.

## Production installation is a later gate

Only after the native fixture runner passes should we prepare a provider snapshot/recovery plan, run read-only preflight, confirm DNF dependency availability and inspect SELinux policy. Do not run `install.sh` until a separate production authorization and installation checklist are completed.
