# CD2.2 security corrective notes

This CD2.2 corrective release hardens the CD2.1 DNS manager and transactional upgrader.

## Cloudflare API destination

The Cloudflare API base URL is now fixed to `https://api.cloudflare.com/client/v4`.
The `VPN_DNS_CF_API_BASE` environment override is ignored and the production
Cloudflare client constructor no longer accepts a caller-supplied base URL.
This prevents a privileged Cloudflare bearer token from being sent to an
environment-selected endpoint.

Tests cover a hostile inherited environment variable, the actual request URL,
rejection of a custom constructor endpoint, and refusal of 3xx redirects without
replaying the bearer token to the redirect target.

## DNS operation lock

The operation lock is opened with `O_NOFOLLOW` and `O_CLOEXEC` where available.
If `O_NOFOLLOW` is unavailable, the operation fails closed. The opened file
descriptor is validated with `fstat`: it must be a root-owned regular file,
have no group/other permissions, and have exactly one hard link. The exclusive
non-blocking `flock` is then acquired on that validated descriptor.

Tests cover symlink rejection, regular private lock acceptance, rejection
of permissive lock modes, and descriptor-based token-file checks for symlinks,
hard links, ownership and private permissions.

## Executable bit for scripts/vpnctl

The CD2.1 review patch records that the pre9 CLI shell test could not execute
`scripts/vpnctl` from an extracted package. The review patch does not include
the unchanged file's Git mode metadata, so this overlay's apply helper sets
the working-tree mode to 0755. Confirm the resulting Git mode with:

```bash
git ls-files -s scripts/vpnctl
stat -f '%Lp %N' scripts/vpnctl
```

The expected Git mode is `100755`. The packaging step must then be repeated
and the relevant CLI test rerun. This overlay does not claim that test has
passed.

## Test-evidence qualification

Earlier test counts describe different source revisions and test scopes.
Do not merge them into a single claim for CD2.2. Record only the exact test
commands, environment, revision and results actually observed after applying
this overlay. No live Cloudflare API mutation or production DNS operation is
required for these security regression tests.
