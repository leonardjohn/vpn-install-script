#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

bash -n "$ROOT/bootstrap.sh"
bash "$ROOT/bootstrap.sh" --help >"$tmp/help"
grep -q -- '--remote-commit' "$tmp/help"
grep -q 'COMMIT' "$tmp/help"

if bash "$ROOT/bootstrap.sh" --remote-commit nope >/dev/null 2>&1; then
  echo 'bootstrap accepted a non-SHA commit' >&2; exit 1
fi
if bash "$ROOT/bootstrap.sh" --remote-commit 0123456789012345678901234567890123456789 --unknown >/dev/null 2>&1; then
  echo 'bootstrap accepted an unknown remote option' >&2; exit 1
fi

grep -q 'codeload.github.com' "$ROOT/bootstrap.sh"
grep -q 'unzip -tq' "$ROOT/bootstrap.sh"
grep -q 'stat.S_ISLNK' "$ROOT/bootstrap.sh"
grep -q 'PurePosixPath' "$ROOT/bootstrap.sh"
grep -q 'exec </dev/tty' "$ROOT/bootstrap.sh"
grep -q 'systemctl show-environment' "$ROOT/bootstrap.sh"
grep -q 'Only Debian 12 is supported' "$ROOT/bootstrap.sh"

grep -q 'Only amd64 is supported' "$ROOT/bootstrap.sh"

# Exercise the exact embedded extractor against a valid archive and hostile ZIPs.
python3 - "$ROOT" "$tmp" <<'PYTEST'
import pathlib, re, stat, subprocess, sys, zipfile
root, work = map(pathlib.Path, sys.argv[1:])
source = (root / "bootstrap.sh").read_text()
start = "python3 - \"$archive\" \"$tmp/source\" \"$remote_commit\" <<'PY'\n"
end = "\nPY\nsource_root="
if start not in source or end not in source:
    raise SystemExit("Could not locate embedded archive validator")
code = source.split(start, 1)[1].split(end, 1)[0]
commit = "a" * 40
prefix = f"vpn-install-script-{commit}"
required = ("install.sh", "lib/common.sh", "locks/binaries.env",
            "scripts/interactive-install.py", "scripts/server-preflight.sh")
def make_zip(path, members):
    with zipfile.ZipFile(path, "w") as z:
        for name, content, mode in members:
            info = zipfile.ZipInfo(name)
            info.external_attr = (mode << 16)
            z.writestr(info, content)
valid = work / "valid.zip"
make_zip(valid, [(f"{prefix}/{name}", b"fixture", stat.S_IFREG | 0o644)
                 for name in required])
dest = work / "valid-out"
ok = subprocess.run([sys.executable, "-c", code, str(valid), str(dest), commit],
                    text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
if ok.returncode:
    raise SystemExit("Valid fixture rejected: " + ok.stderr)
if not (dest / prefix / "install.sh").is_file():
    raise SystemExit("Valid fixture was not extracted")

for label, member in (
    ("traversal", (f"{prefix}/../../escape", b"x", stat.S_IFREG | 0o644)),
    ("backslash", (f"{prefix}/bad\\\\path", b"x", stat.S_IFREG | 0o644)),
    ("symlink", (f"{prefix}/evil-link", b"target", stat.S_IFLNK | 0o777)),
):
    archive = work / f"{label}.zip"
    members = [(f"{prefix}/{name}", b"x", stat.S_IFREG | 0o644) for name in required]
    members.append(member)
    make_zip(archive, members)
    result = subprocess.run([sys.executable, "-c", code, str(archive),
                             str(work / f"{label}-out"), commit],
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode == 0:
        raise SystemExit(f"Malicious {label} archive was accepted")
print("PASS: embedded ZIP validator accepts valid source and rejects traversal, backslash and symlink fixtures")
PYTEST

grep -q 'raw.githubusercontent.com/leonardjohn/vpn-install-script/COMMIT/bootstrap.sh' "$ROOT/README-UPDATE.md"
grep -q 'same full commit SHA' "$ROOT/README-UPDATE.md"
echo 'PASS: commit-pinned remote bootstrap syntax, option validation, extraction guards and documentation'
