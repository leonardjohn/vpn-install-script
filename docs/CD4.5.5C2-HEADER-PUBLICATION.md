# CD4.5.5C2 — First Oracle subscription usage header

## Carried-forward operator evidence

2026-12-19: CD4.5.5C1 Oracle real live meter acceptance PASS. All eight VPN nodes and Shadowsocks UDP relay, all three subscription bodies, verified Oracle egress, exact aggregate native counter delta and no discontinuity. Upload 51,897 bytes, download 100,201 bytes (152,098 total) on the last sample; 10,000,000,000,000 byte configured allowance. Before/after delta 48,690 upload + 94,142 download = 142,832. No service, certificate, protected file, non-meter firewall, timer, quota gate or subscription configuration change. No actual subscription header was published in that stage. This record is operator-reported, not a build-environment VPS observation.

## Scope and safety

This is an additive acceptance harness, **not a new runtime release**. It pins the exact existing CD4.5 archive and the validated previous Python helpers. Oracle ARM64 only, no RackNerd changes. The first publication updates the existing usage ledger via the read-only native counter acquisition from CD4.5.5C1 (never recreates a missing table) and invokes the exact released usage.publish() function with the sampled value. The Nginx change is three numeric Subscription-Userinfo directives in the existing canonical authenticated aliases. No expiration is fabricated. The UTC reset date is independent from a real account expiry.

This operation performs a live Nginx configuration test and a graceful reload after explicit operator confirmation. Worker processes may change; the master, Xray, sing-box and SSH master PIDs must remain unchanged. A brief service impact remains possible. Do not run during other host maintenance, certificate issuance, or within 15 minutes of the next scheduled renewal or UTC month reset. Retain the existing recovery archive. A changed ledger, certificate generation, protected configuration or service PID since the accepted live sample requires review instead of automatic adoption. Successful scheduled certificate *checks* between stages are allowed if other protected fingerprints are unchanged.

Before and after server-side HTTPS checks use loopback with the configured real TLS hostname and certificate verification (no insecure TLS), including get, head, exact subscription body digests, wrong-token and root 404 without a header. External direct IPv4 tests require the configured public IP, verified hostname, identical exact numeric header and body SHA for each profile. The existing isolated client acceptance module then validates profile structure and retests all eight VPN nodes and Shadowsocks UDP relay. No existing Clash Verge settings are modified.

The root-only publication evidence directory records the protected state, saved original and expected config bytes, and sampled ledger. These files contain sensitive data; never download/send them as ordinary logs. The released helper also preserves root-only nginx-original.conf in the meter state directory. Nginx bytes, ownership, mode, xattrs and SELinux labels are checked; the complete effective nginx -T dump must match the original with only the three expected directives substituted. No quota policy, traffic timer, engine gate, firewall edit or service restart is authorized. Only the graceful Nginx reload (and a rollback reload if needed) is authorized.

The server adapter attempts local rollback only when the config still matches its exact rendered replacement, its metadata and saved backup match, and then checks original bytes and headerless local HTTPS. The accounting sample and private backup remain. If rollback cannot be verified, the operator must inspect privately. If a public/client check fails after server publication, the script reports REVIEW REQUIRED and does not blindly repeat or automatically change Nginx based on an external network failure.

## Execution

From ordinary macOS, verify the delivered SHA256SUMS ledger. Run the supplied Mac wrapper with the Oracle SSH alias, external NIC, quota in bytes, the actual private CD4.5.5C1 session directory, configured subscription hostname, server hostname and expected public egress IP. It requires the original archive and prior three validation Python harnesses beside it (or explicit environment path overrides), and the known existing Clash Verge core. Confirm PUBLISH ORACLE USAGE HEADER. No further change until both the server and external tests pass.

Client logs and checksum ledger are retained in a private evidence directory. The existing client helper keeps subscription URLs, profile content and client logs in a separate mode-0700 directory; never publish those files.

The header is a **snapshot**, not a continuous live reading; no background sampler or publisher is installed yet. The GUI may display units in its own convention, and its refresh behavior and layout must be verified separately (CD4.5.5C3). Provider bandwidth and this client-facing transport meter have different scopes. No production quota is armed. No need to re-import an existing working subscription; a later GUI check can refresh the existing profile.

## Builder checks

- 15/15 local scope/header/body/TLS request tests passed, including exact header count, wrong-token 404, full effective-config diff, no token in command arguments, refusal of invalid path or wrong peer, and actual released renderer roundtrip.
- Real isolated loopback HTTPS fixture with a temporary certificate trusted only for the fixture: 3 GET, 3 HEAD, 3 wrong-token 404 plus root 404, exact headers and digests; wrong TLS hostname correctly rejected.
- Bash syntax and Python compilation passed. Additive patch checked/applied over the earlier validation overlay. Runtime archive unchanged.
- No real Oracle publication/reload, external header, production rollback, client GUI refresh or production quota activation performed in this build environment. Those require operator acceptance. No Git commit or push.
