"""Pin the NVIDIA NRAS signing keys that new archives were signed with (docs/design/phase3.md §1).

NVIDIA rotates its keys many times a day, so a fresh `fuin archive` is usually signed by a key policy/nras-jwks.json doesn't
pin yet (CAN'T CERTIFY nras_key_unapproved). For each sidecar given, this script appends the token's key only if:
  1. NVIDIA's live key set lists that kid right now (the key is taken from NVIDIA, never from the sidecar), and
  2. the archived token verifies under that key, bound to its certificate's nonce at its fetch time.
It appends and never edits or removes an entry. Review the diff, commit it, then release (scripts/release_policy.sh).

Usage: uv run python scripts/pin_nras_keys.py examples/cert-…archival.json [...]   (or the certificates themselves)
       uv run python scripts/pin_nras_keys.py --dry-run …                         (checks only, writes nothing)
"""
import json
import sys
from pathlib import Path

import requests

from fuin import archival
from fuin import attestation as A

FIELDS = ("kty", "crv", "kid", "x", "y")


def sidecar_and_cert(path: Path) -> tuple[Path, Path]:
    if path.name.endswith(".archival.json"):
        return path, path.with_name(path.name.removesuffix(".archival.json") + ".json")
    side = archival.find_sidecar(path)
    if side is None:
        raise SystemExit(f"{path}: no <cert>.archival.json sidecar beside it (run `fuin archive {path}` first)")
    return side, path


def main(argv: list[str]) -> int:
    dry = "--dry-run" in argv
    paths = [Path(a) for a in argv if a != "--dry-run"]
    if not paths:
        raise SystemExit(__doc__)
    policy = json.loads(A.NRAS_JWKS_POLICY.read_text(encoding="utf-8"))
    pinned = {k["kid"] for k in policy["keys"]}
    live = None
    added, failed = [], 0
    for p in paths:
        side, cert_path = sidecar_and_cert(p)
        nr = json.loads(side.read_text(encoding="utf-8")).get("nras")
        if not isinstance(nr, dict) or "token" not in nr:
            print(f"{side}: no NVIDIA token in this archive; nothing to pin"); continue
        kid = A.nras_unpinned_kid(nr["token"], {"keys": policy["keys"] + added})
        if kid is None:
            print(f"{side}: its key is already pinned (or the token is malformed)"); continue
        if live is None:  # one fetch of NVIDIA's key set for the whole run
            r = requests.get(A.NRAS_JWKS, timeout=30)
            r.raise_for_status()
            live = {k.get("kid"): k for k in r.json().get("keys", [])}
        jwk = live.get(kid)
        if jwk is None or jwk.get("kty") != "EC" or jwk.get("crv") != "P-384":
            print(f"{side}: key {kid} is NOT in NVIDIA's live key set as a P-384 key; not pinning it", file=sys.stderr)
            failed += 1; continue
        entry = {f: jwk[f] for f in FIELDS}
        nonce = json.loads(cert_path.read_text(encoding="utf-8"))["run"]["preflight_nonce"]
        if not A.nras_token_ok(nr["token"], nonce, now=float(nr["fetched_at"]), pinned_only=True, jwks_policy={"keys": [entry]}):
            print(f"{side}: the archived token does not verify under NVIDIA's key {kid} for this certificate; not pinning it",
                  file=sys.stderr)
            failed += 1; continue
        added.append(entry)
        print(f"{side}: key {kid} is in NVIDIA's live key set and verifies this archive: {'would pin' if dry else 'pinning'}")
    if added and not dry:
        policy["keys"].extend(added)
        A.NRAS_JWKS_POLICY.write_text(json.dumps(policy, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"appended {len(added)} key(s) to {A.NRAS_JWKS_POLICY}. Review the diff, commit it, then run scripts/release_policy.sh.")
    elif not added:
        print("nothing to pin")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
