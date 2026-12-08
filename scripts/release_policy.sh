#!/usr/bin/env bash
# Patch release for reviewed verifier policy (docs/design/phase3.md §3): a new attestation policy, newly pinned NVIDIA NRAS
# keys (scripts/pin_nras_keys.py), or both. Checks each is reviewed and in use, bumps the patch version, writes the CHANGELOG
# entry, runs the tests, pushes, dispatches the re-verify, and prints the tag command. It never tags: the tag publishes to
# PyPI, so that stays the owner's yes.
#
# Usage: scripts/release_policy.sh "accepts NEAR's <what changed> (<signers/OS note>)"   # the CHANGELOG sentence
#        scripts/release_policy.sh --dry-run "..."                                      # checks only, changes nothing
# Run on a clean, up-to-date main after the reviewed policy commit is pushed (attestation: the policy file, owner.py pointer
# and evidence note; NVIDIA keys: the appended policy/nras-jwks.json entries).
set -euo pipefail
cd "$(dirname "$0")/.."
dry=0; [ "${1:-}" = "--dry-run" ] && { dry=1; shift; }
what=${1:?usage: scripts/release_policy.sh [--dry-run] "CHANGELOG sentence"}
die() { echo "release_policy: $*" >&2; exit 1; }

[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || die "not on main"
[ -z "$(git status --porcelain)" ] || die "working tree not clean"
git fetch -q origin main
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || die "local main differs from origin/main: pull or push first"

# What is new and releasable. Prints "N version new_version ATT(0|1) NRAS_COUNT".
read -r n cur new att nras < <(python3 - <<'EOF'
import json, re, subprocess, sys, tomllib
from pathlib import Path
files = sorted(Path("policy").glob("attestation-v*.json"), key=lambda p: int(re.search(r"v(\d+)", p.stem).group(1)))
latest = files[-1]; n = int(re.search(r"v(\d+)", latest.stem).group(1))
att = f"**Attestation policy v{n}:**" not in Path("CHANGELOG.md").read_text()
if att:  # an unreleased attestation policy must be reviewed, in use and have its evidence
    note = json.loads(latest.read_text())["note"]
    seg = note[note.rfind(f"v{n} ("):]
    if not seg.startswith(f"v{n} ("):
        sys.exit(f"release_policy: {latest} has no v{n} entry in its note")
    if "review before use" in seg.split(")")[0]:
        sys.exit(f"release_policy: {latest} is still a draft (its note says 'review before use'); review it first")
    if f'"{latest.name}"' not in Path("src/fuin/owner.py").read_text():
        sys.exit(f"release_policy: src/fuin/owner.py ATTESTATION_POLICY does not point at {latest.name}")
    if not list(Path("evidence").glob(f"*-attestation-policy-v{n}")):
        sys.exit(f"release_policy: no evidence/*-attestation-policy-v{n}/ review note")
# NVIDIA keys pinned since the last release tag (append-only: a removed or edited key is refused)
tag = subprocess.run(["git", "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*"], capture_output=True, text=True).stdout.strip()
old = subprocess.run(["git", "show", f"{tag}:policy/nras-jwks.json"], capture_output=True, text=True) if tag else None
old_keys = json.loads(old.stdout)["keys"] if old is not None and old.returncode == 0 else []
cur_keys = json.loads(Path("policy/nras-jwks.json").read_text())["keys"]
if cur_keys[:len(old_keys)] != old_keys:
    sys.exit(f"release_policy: policy/nras-jwks.json changed or removed keys released in {tag}: it is append-only")
nras = len(cur_keys) - len(old_keys)
if not att and not nras:
    sys.exit(f"release_policy: nothing new to release: attestation policy v{n} is in the CHANGELOG and no NVIDIA keys were pinned since {tag}")
cur = tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"]
a, b, c = map(int, cur.split("."))
print(n, cur, f"{a}.{b}.{c + 1}", int(att), nras)
EOF
) || exit 1
git tag -l "v$new" | grep -q . && die "tag v$new already exists"
grep -q "^## $new " CHANGELOG.md && die "CHANGELOG already has $new"
parts=(); [ "$att" = 1 ] && parts+=("attestation policy v$n"); [ "$nras" -gt 0 ] && parts+=("$nras NVIDIA key(s) pinned")
summary=$(IFS=, ; echo "${parts[*]}" | sed 's/,/ and /')
echo "$summary reviewed and in use; release $cur -> $new"
[ $dry = 1 ] && { echo "dry run: nothing changed"; exit 0; }

env -u NEARAI_API_KEY uv run pytest -q
sed -i.bak "s/^version = \"$cur\"/version = \"$new\"/" pyproject.toml && rm pyproject.toml.bak
python3 - "$new" "$n" "$att" "$nras" "$what" <<'EOF'
import sys, datetime, glob
from pathlib import Path
new, n, att, nras, what = sys.argv[1:]
lines = []
if att == "1":
    ev = sorted(glob.glob(f"evidence/*-attestation-policy-v{n}"))[-1]
    lines.append(f"- **Attestation policy v{n}:** {what.rstrip('.')}. Published certificates were never affected. Review: `{ev}/`.")
if int(nras):
    lead = "" if att == "1" else f" {what.rstrip('.')}."
    lines.append(f"- **NVIDIA signing keys:** {nras} key(s) appended to `policy/nras-jwks.json`, each listed in NVIDIA's live key set "
                 f"and checked against the archive it signs (`scripts/pin_nras_keys.py`).{lead}")
p = Path("CHANGELOG.md"); t = p.read_text()
head = "# Changelog\n\n"
assert t.startswith(head), "CHANGELOG.md must start with '# Changelog'"
p.write_text(head + f"## {new} ({datetime.date.today().isoformat()})\n\n" + "\n".join(lines) + "\n\n" + t[len(head):])
EOF
uv lock -q
git add pyproject.toml uv.lock CHANGELOG.md
git commit -q -m "fuin $new: $summary"
git push -q origin main
sha=$(git rev-parse HEAD)
gh workflow run reverify.yml --ref main
echo "pushed $sha (fuin $new). When CI and re-verify are green on ${sha:0:7}, the owner tags:"
echo "  git tag -a v$new $sha -m \"fuin $new: $summary\" && git push origin v$new"
