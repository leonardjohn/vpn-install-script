# Changelog

## 0.1.0-pre6

- Replaced the legacy HTTP-01 and incomplete installer wiring with a one-command Debian 12 amd64 installation using the existing credential and configuration generators.
- Added Cloudflare token and zone checks, apex and wildcard DNS-01 issuance, and a digest gate for acme.sh 3.1.7.
- Added IPv4-only operation with a private CA, verified IP SANs, and a separately configured and checked REALITY hostname.
- Added four daily renewal checks, certificate and key validation, atomic activation and rollback on service failure.
- Added HTTPS subscription generation for Mihomo, Shadowrocket and v2rayNG with TLS verification enabled.
- Preserved the pinned Xray and sing-box installer and lock file byte for byte.
