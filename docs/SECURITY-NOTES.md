# Security and behavior notes

- `SERVER_ADDRESS` is the client dial address; `REALITY_SNI` is a hostname sent in the REALITY handshake. They are independent.
- A user-supplied SNI is not automatically valid. The server must serve/accept that name through the configured REALITY target, and the target must satisfy REALITY's TLS/handshake requirements. This package only validates syntax.
- The VMISS-derived local fallback target is `127.0.0.1:9443`. A later installer must create and verify the fallback service before starting the REALITY inbound.
- IPv4-only mode uses a self-signed IP-SAN certificate for ordinary TLS services. This is not publicly trusted. Prefer installing/trusting the CA/certificate on clients. Disabling certificate verification weakens authentication and must be an explicit client-side choice.
- A domainless subscription endpoint over HTTPS has the same trust issue. No public subscription endpoint is enabled by this pre-release.
- Generated credentials are sensitive. The credentials directory must remain mode 0700 and its JSON file mode 0600.

## Remote bootstrap trust chain (pre9.2)

The bootstrap script is a privileged code entry point. Download it to a private temporary directory and verify its published SHA-256 before executing it with sudo; do not pipe an unverified script into a root shell. The bootstrap then downloads the pre9 payload over HTTPS, verifies the embedded SHA-256 pin, validates ZIP entry names and file types, and safely extracts it before invoking `install.sh`. The payload hash protects against a changed release asset, while the separately verified bootstrap hash protects the first privileged script. The installer still refuses existing managed deployments and is intended only for a fresh host.
