#!/usr/bin/env bash
# Patch release for a reviewed attestation policy (docs/design/phase3.md §3): checks the policy is reviewed and in use,
# bumps the patch version, writes the CHANGELOG entry, runs the tests, pushes, dispatches the re-verify, and prints the
# tag command. It never tags: the tag publishes to PyPI, so that stays the owner's yes.
#
# Usage: scripts/release_policy.sh "accepts NEAR's <what changed> (<signers/OS note>)"   # the CHANGELOG sentence
#        scripts/release_policy.sh --dry-run "..."                                      # checks only, changes nothing
# Run on a clean, up-to-date main after the reviewed policy commit (policy file, owner.py pointer, evidence) is pushed.
set -euo pipefail
cd "$(dirname "$0")/.."
dry=0; [ "${1:-}" = "--dry-run" ] && { dry=1; shift; }
what=${1:?usage: scripts/release_policy.sh [--dry-run] "CHANGELOG sentence"}
die() { echo "release_policy: $*" >&2; exit 1; }

[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || die "not on main"
[ -z "$(git status --porcelain)" ] || die "working tree not clean"
git fetch -q origin main
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || die "local main differs from origin/main: pull or push first"

# The newest policy must be reviewed, in use, and have its review evidence. Prints "N version new_version".
read -r n cur new < <(python3 - <<'EOF'
import json, re, sys, tomllib
from pathlib import Path
files = sorted(Path("policy").glob("attestation-v*.json"), key=lambda p: int(re.search(r"v(\d+)", p.stem).group(1)))
latest = files[-1]; n = int(re.search(r"v(\d+)", latest.stem).group(1))
note = json.loads(latest.read_text())["note"]
seg = note[note.rfind(f"v{n} ("):]
if not seg.startswith(f"v{n} ("):
    sys.exit(f"release_policy: {latest} has no v{n} entry in its note")
if "review before use" in seg.split(")")[0]:
    sys.exit(f"release_policy: {latest} is still a draft (its note says 'review before use'); review it first")
if f'"{latest.name}"' not in Path("src/fuin/owner.py").read_text():
    sys.exit(f"release_policy: src/fuin/owner.py ATTESTATION_POLICY does not point at {latest.name}")
if f"**Attestation policy v{n}:**" in Path("CHANGELOG.md").read_text():
    sys.exit(f"release_policy: CHANGELOG already lists attestation policy v{n}: it has been released")
if not list(Path("evidence").glob(f"*-attestation-policy-v{n}")):
    sys.exit(f"release_policy: no evidence/*-attestation-policy-v{n}/ review note")
cur = tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"]
a, b, c = map(int, cur.split("."))
print(n, cur, f"{a}.{b}.{c + 1}")
EOF
) || exit 1
git tag -l "v$new" | grep -q . && die "tag v$new already exists"
grep -q "^## $new " CHANGELOG.md && die "CHANGELOG already has $new"
echo "policy v$n reviewed and in use; release $cur -> $new"
[ $dry = 1 ] && { echo "dry run: nothing changed"; exit 0; }

env -u NEARAI_API_KEY uv run pytest -q
sed -i.bak "s/^version = \"$cur\"/version = \"$new\"/" pyproject.toml && rm pyproject.toml.bak
python3 - "$new" "$n" "$what" <<'EOF'
import sys, datetime, glob
from pathlib import Path
new, n, what = sys.argv[1:]
ev = sorted(glob.glob(f"evidence/*-attestation-policy-v{n}"))[-1]
p = Path("CHANGELOG.md"); t = p.read_text()
entry = (f"## {new} ({datetime.date.today().isoformat()})\n\n- **Attestation policy v{n}:** {what.rstrip('.')}. "
         f"Published certificates were never affected. Review: `{ev}/`.\n\n")
head = "# Changelog\n\n"
assert t.startswith(head), "CHANGELOG.md must start with '# Changelog'"
p.write_text(head + entry + t[len(head):])
EOF
uv lock -q
git add pyproject.toml uv.lock CHANGELOG.md
git commit -q -m "fuin $new: attestation policy v$n"
git push -q origin main
sha=$(git rev-parse HEAD)
gh workflow run reverify.yml --ref main
echo "pushed $sha (fuin $new). When CI and re-verify are green on ${sha:0:7}, the owner tags:"
echo "  git tag -a v$new $sha -m \"fuin $new: attestation policy v$n\" && git push origin v$new"
