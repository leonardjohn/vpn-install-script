# CD4.9-SEC1 — Repository security and privacy

This update is for the development checkout and hosted repository, **not** a
VPS management upgrade. Do not install or restart any production component for
this update. Previous native fresh-install gates are unchanged.

## Scope and historical audit

The operator's pre-SEC1 audit of the merged CD4.9 source (273 tracked files,
seven additional source snapshots) found no confirmed credential exposure.
A subsequent local Gitleaks 8.30.1 scan of 40 reachable commits reported zero
findings. That is a point-in-time, scoped result; it does not cover inaccessible
refs, other clones/forks, GitHub release assets, issues, PR discussions,
Actions logs/artifacts or future changes. No credentials were validated against
providers and no history was rewritten.

Public examples and fixtures now use fictional identifiers and reserved
`.test` domains. Replace them with operator-owned domains in protected configs
before any real deployment. Historical reports retain their acceptance facts
but omit operator-specific endpoints and backup identifiers. Earlier Git
commits may still contain those identifiers; a normal source update does not
erase history.

The previous core-only installer recognized a specific production hostname
and could automatically copy a committed preset. That shortcut is retired.
An explicit old `VPN_INSTALL_PRESET` other than empty or `interactive` fails
closed when collecting configuration. Domain-mode entry prompts require
operator-supplied hostnames, rather than defaulting to public examples. For
unattended fresh deployment, create a private configuration outside the repo
with mode 0600 and use the existing `--config` route. The combined CD4.9 fresh
frontend, runtime credentials, installed components, protocol ports, binary
pins and TLS/SSH/traffic policies are unchanged. The pinned historical remote
bootstrap payload itself is unchanged; use verified current source when
choosing the current workflow.

## Local protection on the operator workstation

Install the independently reviewed scanner (the CI pin is 8.30.1), then
run from the Git repository. These commands do not contact or change the VPSs.

```bash
brew install gitleaks
gitleaks version
# Optional smoke test: generates a synthetic token only in a disposable repo.
python3 -B tools/security/verify-gitleaks.py
git fetch --all --tags
git rev-parse --is-shallow-repository
# If true, first fetch the complete history: git fetch --unshallow origin
bash tools/security/scan-secrets.sh --history
# Before committing staged changes:
bash tools/security/scan-secrets.sh --staged
```

The wrapper rejects shallow history mode, uses built-in Gitleaks rules and an
empty private ignore file, asks Gitleaks not to honor inline allow comments,
redacts logs and discards raw scanner output. It never writes a raw findings
artifact to the repository. A finding returns 10 and scanner/usage errors
return a nonzero error; both must block acceptance. History mode scans locally
reachable commits; it does not itself fetch anything or scan untracked files.

Review the optional local hook installer before running it:

```bash
bash tools/security/install-pre-commit.sh
```

It installs a staged-change scanner only into this clone's default pre-commit
hook path, refusing to replace an existing hook or a configured custom hook
path. With an existing hook manager, integrate the staged-scan command
manually instead. Hooks are local and are not copied by Git clone. To remove
the optional hook, first confirm its contents match the hook installed by
this script, then remove only that file. Do not remove another project's hook.
A hook can be bypassed; it is not a substitute for CI and push protection.

Keep working environment files, credential JSON, private keys, recovery
archives, subscription URLs and profiles, QR exports and live audit evidence
outside the repository. The ignore rules are defense in depth, not a
permission boundary: they do not protect tracked files or force-added files.
Never commit a private archive, an unredacted scanner report, or a real secret
under an otherwise allowed filename. Tracked `*.env.example`,
`config/*.example.json` and `locks/binaries.env` remain legitimate public
templates or version locks; never place credentials in them.

## GitHub Actions gate

`.github/workflows/secret-scan.yml` runs on pushes, pull requests and manual
dispatch. It uses the checkout action pinned to a full commit SHA with
complete history and no persisted checkout credentials. The job uses
read-only repository permissions and downloads a specific Gitleaks Linux
x64 release, checks a pinned SHA-256 and executes only the verified binary.
There is no SARIF upload, raw findings artifact, provider credential, deployment
secret or write token required. A digest mismatch, failed download or scanner
failure stops the job. Do not change this to `pull_request_target` with
untrusted checkout or provide deployment secrets to the job.

After pushing the review branch, inspect the live Actions result before merge.
Once the workflow passes, configure a required status check for the protected
default branch if available. Keep changes to the workflow/security tools under
review. The CI workflow is new and is not accepted until its first live run.

## Repository settings (owner action)

On GitHub, open repository **Settings → Advanced Security** (under Security and
quality; labels and availability depend on repository/account settings).
Check Secret Protection / secret scanning and enable push protection where
available. Review alerts under **Security and quality → Secret scanning**.
A detected push-protection warning should not be bypassed without verifying
whether it is a genuine credential. Consider the GitHub no-reply email for
future commits if personal commit metadata is not intended for publication.
These are account/repository-side settings; committing this workflow does not
enable them automatically.

## Investigating a finding

Treat every unverified finding as sensitive. Reproduce with Gitleaks in a
private directory outside the repository, using a restrictive umask; do not
paste raw findings or logs into chat or GitHub. Share only the rule, safe file
path, line and commit ID if needed. Verify suspicious values by context, not
by using them to authenticate. A true leaked credential must be revoked or
rotated first; separately assess history cleanup, downstream copies and any
impact on production. No blanket test or file allowlists are recommended.
Default scanner rules are not exhaustive (e.g., arbitrary VPN secrets and
encoded or non-text content need additional review when relevant).

References:
- [Gitleaks](https://github.com/gitleaks/gitleaks)
- [Gitleaks 8.30.1 release](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1)
- [GitHub push protection](https://docs.github.com/en/code-security/how-tos/secure-your-secrets/prevent-future-leaks/enable-push-protection)
- [GitHub secret scanning](https://docs.github.com/en/code-security/how-tos/secure-your-secrets/detect-secret-leaks/enable-secret-scanning)
- [Removing sensitive data](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)
