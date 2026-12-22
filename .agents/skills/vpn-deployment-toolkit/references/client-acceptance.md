# Client subscriptions and native acceptance

## Generate and deliver profiles safely

Current source single-address scripts/render_subscriptions.py emits:
- mihomo.yaml: 8 protocol nodes, JSON serialized as YAML-compatible syntax.
- shadowrocket.txt: 8 individual protocol links.
- v2rayng.txt: 5 links (REALITY, XHTTP, Shadowsocks, Trojan, VMess; not AnyTLS/Hysteria2/TUIC in this project renderer).
Original manual dual-domain VMISS profile counts 16/16/8 were distinct. Verify actual renderer/source and client support; don't force old counts, silently drop a protocol or assume a version supports a scheme. Historical clients tested Clash Verge/Mihomo, Shadowrocket iOS, v2rayNG Android; app/core versions can change. For REALITY preserve chrome fingerprint, minClientVer 1.8.2, correct server public key/short ID and SNI; current Mihomo renderer sets support-x25519mlkem768 true. This is independent of SSH KEX. Don't claim other clients support that setting without checking real version. Do not disable TLS certificate verification. Original manual obfs setting, multi-domain profiles and cert/hostnames aren't defaults of current single-address Toolkit.

Nginx token-protects all three subscription endpoints, correct token only; keep URLs and tokens private. A secret URL is a credential and QR is not redacted. Never paste actual values to chat, publish logs/profiles or screenshots, export into repo or cloud public folder. Private directories 0700, files 0600, choose new destination, refuse symlinks/overwrites. Transfer only needed files via authenticated SSH/SCP. If client can't validate IP CA, use domain mode or scoped trusted import, never allowInsecure.

On supported managed host only, in private terminal:
```bash
sudo vpn-sub urls
sudo vpn-sub links reality
sudo vpn-sub qr mihomo
sudo vpn-sub png shadowrocket /root/vpn-qr-new
sudo vpn-sub export /root/vpn-export-new --qr
```
Use new output directory; don't run all examples unnecessarily. vpn-sub interactive menu or vpnctl subscriptions subcommands equivalent. Selectors mihomo/shadowrocket/v2rayng, reality/xhttp/anytls/hysteria2/tuic/shadowsocks/trojan/vmess. QR requires qrencode; decode test requires zbarimg. Current IPv4 export includes ipv4-ca.pem; verify public CA hash via install record before scoped import. Dedicated token-protected HTTPS endpoints on standard 8448; preserve existing manual route layout when operating legacy. Do not add unrelated WARP tests.

For a legacy standalone host without vpn-sub, do not install the whole Toolkit to obtain QR codes. Use the existing URL/link privately with a trusted offline/local QR encoder (avoid web QR tools, logs, shell history and uploads), or develop a separate reviewed compatible exporter that preserves both domains, current token, and legacy credentials. Treat any install of the managed CLI as a separate compatibility project.

## Native acceptance — gate every new deployment

Run on authorized disposable test host and operator clients, not production mutation. Keep current user client config/proxy isolated (separate temporary profile/test port); confirm app compatibility. Do not post secret endpoint bodies.
1. Verify host identity, trusted SSH fresh key-only connection, actual installed versions and architecture, root-owned service/config and expected groups, SELinux enforcing unchanged where applicable, native engine config checks, no sustained startup errors, exact TCP/UDP listeners, required external provider/guest ingress. No unrelated rule/service changes. Confirm active engine/Nginx/renewal services. Verify loopback-only fallback in domain mode; absent (reserved) in IPv4.
2. Validate cert SAN, chain, expiry, private-key correspondence and correct identity for every configured service. Verify actual external subscription HTTPS chain/hostname or IP with trusted CA, never curl -k. Check local and remote positive authenticated GET/HEAD response, correct content/profile count, negative wrong token 404 and no usage header/body disclosure; keep private logs and compare checksums without printing bodies. In IPv4 ensure client trusts exactly exported public CA and verifies IP; wrong IP/CA rejects. Verify renewal separately (timer success is not new issuance).
3. Launch each intended profile in actual client. Test VLESS REALITY+Vision and XHTTP/TLS, AnyTLS, Hysteria2, TUIC, Shadowsocks TCP+UDP, Trojan, VMess WS through intended node. Require actual HTTPS traffic via node with identity of selected VPS and correct public egress, useful upload/download, UDP where supported, inspect sanitized errors. A delay result or imported profile alone is insufficient. For v2rayNG test five current supported entries; verify client-specific capability before expanding. Leave user production selection/system proxy intact.
4. Check BBR status and kernel support (TCP policy is not QUIC/UDP congestion test); verify only intended settings changed. Independently verify SSH hybrid KEX where supported using fleet check. No SSH policy change as part of core install.
5. Check traffic ledger receives meaningful upload/download deltas on intended VPN ports only (transport bytes incl overhead/retransmits, not provider billing). Verify timer/publisher state, actual live TLS subscription-userinfo header and refresh in app. Test wrong-token protection. Local monthly reset only on approved test target; archive and same calendar; no provider side reset. Observe natural rollover/reboot separately. Do not force exhausted quota or system clock on production; test failure/restore on disposable host.
6. Verify cert renewals, restart/reboot persistence, backup integrity and actual restore in separate disposable environment. Record tested OS, arch, address mode, source identity, app/core version, executed commands, live/fixture distinction, pass/fail/skip and evidence. Pending gates are not PASS; don't confuse installed engine version with working protocol.

Troubleshooting: inspect listener and provider/firewall route first; then native engine config/logs, SNI target TLS1.3/H2, client profile options/chain, actual test request. Wrong REALITY auth often reflects fingerprint, min version, key/short ID, target/SNI mismatch; don't rotate production credentials merely to troubleshoot. Invalid certificate chain/name -> remediate cert, DNS, SNI, trust; never disable verification. QUIC issue -> UDP ingress and actual protocol logs. No delay may indicate selected node/app mismatch. Health fail during legitimate CD4.5 quota block -> check quota; never start blocked engine manually.
