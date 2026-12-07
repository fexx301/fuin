"""Build site/data.js, site/hero-data.js and lazy-loaded site/certs/*.json for the interactive results page.

Usage: uv run python scripts/build_page.py
Bundles, from committed files only: compact summary metadata for the page (rounds, scores, score breakdowns,
revealed Q&A summaries, verifier config, manifest) in site/data.js (~100 KB), the hero dot map in site/hero-data.js,
and each slimmed certificate (attestation reports trimmed to what the browser checks: quote, event log, app_compose,
nonce and deployment log; GPU payload dropped since NRAS blocks browsers) in its own site/certs/<name>.json file
fetched on demand when the user selects or verifies it.
"""
import base64
import glob
import hashlib
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, "src")
from fuin import archival, attestation, diagnose, near, owner, provenance, tee  # noqa: E402
from fuin import policy as P  # noqa: E402


def slim(cert: dict) -> dict:
    c = json.loads(json.dumps(cert))
    keep = lambda a: {"signing_address": a["signing_address"], "model_name": a.get("model_name"), "request_nonce": a.get("request_nonce"),
                      "intel_quote": a.get("intel_quote"), "event_log": a.get("event_log"),
                      "info": {"tcb_info": {"app_compose": a.get("info", {}).get("tcb_info", {}).get("app_compose")},
                               "os_image_hash": a.get("info", {}).get("os_image_hash")},  # the browser's OS check needs it
                      # the browser replays NEAR's attested deployment log, as provenance.trace does
                      **({"compose_manager_attestation": {k: a["compose_manager_attestation"].get(k) for k in
                                                          ("actions", "actions_hash", "nonce", "report_data", "quote")}}
                         if a.get("compose_manager_attestation") else {})}
    c["run"]["model_report"] = {"model_attestations": [keep(a) for a in cert["run"]["model_report"]["model_attestations"]]}  # GPU payload dropped
    return c


def recorded(rid: str, path: str) -> dict:
    """The latest `fuin verify --json` result for these exact certificate bytes (matched by cert_sha256); a result
    recorded for an earlier version of the file never counts."""
    sha, found = hashlib.sha256(Path(path).read_bytes()).hexdigest(), None
    # the round's own record first, then any later re-verification (e.g. under a newer attestation policy) overrides it
    for f in sorted(glob.glob(f"evidence/*-round-{rid}/verify.jsonl")) + sorted(glob.glob("evidence/*-reverify-*/verify.jsonl")):
        for line in open(f):
            r = json.loads(line)
            if Path(r["cert"]).name == Path(path).name and r.get("cert_sha256") == sha:
                found = {k: r.get(k) for k in ("outcome", "code", "checks", "warnings", "scope", "trace")}
    if found is None:
        raise SystemExit(f"no recorded fuin verify result for the current bytes of {path}: record one with fuin verify --json")
    return found


def hands() -> dict:
    rows = Path("site/hands-dots.txt").read_text().split("\n")
    w = max(len(r) for r in rows)
    mid = w // 2
    left = max((max(i for i, ch in enumerate(r[:mid]) if ch != " "), j) for j, r in enumerate(rows) if r[:mid].strip())
    right = min((min(i for i, ch in enumerate(r) if ch != " " and i >= mid), j) for j, r in enumerate(rows) if r[mid:].strip())
    return {"rows": rows, "cols": w, "gap": {"x": (left[0] + right[0]) / 2 / w, "y": (left[1] + right[1]) / 2 / len(rows)}}


def _mode(cert: dict) -> str:
    pol = cert["benchmark"]["policy"]
    if P.is_asked_round(pol):
        return "asked"
    if P.is_tee_round(pol):
        return "tee"
    return "sampled"


def _cls_short(cls: str) -> str:
    return "cut" if cls == "cut off" else cls


def _answer_text(response_b64: str) -> str:
    try:
        return (json.loads(base64.b64decode(response_b64))["choices"][0]["message"].get("content") or "").strip()
    except (ValueError, KeyError, IndexError, TypeError):
        return ""


def _compact_recorded(rec: dict | None) -> dict | None:
    if not rec:
        return None
    ch = {n: d for n, _, d in (rec.get("checks") or [])}
    line = None
    if ch.get("attestation") and ch.get("deployment trace"):
        import re as _re
        att = _re.sub(r" under attestation-v\d+", "", ch["attestation"])
        bp = ""
        if ch.get("build provenance"):
            partial = any("build provenance" in w for w in (rec.get("warnings") or []))
            bp = "; build provenance verified for some serving images (SLSA)" if partial else "; serving image build provenance verified (SLSA)"
        ts = "; every answer scored in a TEE" if ch.get("tee score") else ""
        line = f"{att}; deployment traced{bp}{ts}"
    svcs = [
        {k: s.get(k) for k in ("model_path", "model_revision", "adapter") if s.get(k) is not None}
        for s in ((rec.get("trace") or {}).get("services") or [])
    ]
    return {"line": line, "services": svcs}


def _summary_entry(cert: dict, file_path: str, cert_file: str, rec: dict | None, archival_file: str | None = None) -> dict:
    b, r, a = cert["benchmark"], cert["run"], cert["audit"]
    ev = r.get("evidence") or {}
    bd = diagnose.breakdown(cert)
    return {
        "file": file_path,
        "cert_file": cert_file,
        **({"archival_file": archival_file} if archival_file else {}),
        "model_id": r["model_id"],
        "total_score": r["total_score"],
        "n": b["n"],
        "run_index": r["run_index"],
        "mode": _mode(cert),
        "encrypted": P.is_e2ee(b["policy"]),
        "seal_tx": b.get("seal_tx"),
        "commit_tx": r.get("commit_tx"),
        "close_tx": a.get("close_tx"),
        "reveals_count": len(a.get("reveals") or []),
        "has_reveals": bool(a.get("reveals")),
        "has_tee_score": bool(ev.get("tee_score")),
        "has_tee_ground": bool(ev.get("tee_ground")),
        "has_tee_asked": bool(ev.get("tee_asked")),
        "failed_attempts": len(ev.get("attempt_log") or []),
        "breakdown": {"correct": bd["correct"], "wrong": bd["wrong"], "format": bd["format"], "cut": bd["cut off"]},
        "recorded": _compact_recorded(rec),
    }


def _round_reveals(raw_certs: list[dict]) -> list[dict]:
    if not raw_certs or not raw_certs[0]["audit"]["reveals"]:
        return []
    per = []
    for c in raw_certs:
        sc = {it["i"]: it["score"] for it in c["run"]["items"]}
        rv = {x["i"]: x for x in c["audit"]["reveals"]}
        per.append((c["run"]["model_id"], sc, rv))
    out = []
    for x in raw_certs[0]["audit"]["reveals"]:
        answers = []
        for model_id, sc, rv in per:
            rx = rv[x["i"]]
            cls = _cls_short(diagnose.classify(rx["item"], rx["response_b64"], sc[x["i"]]))
            # Keep revealed model text base64-encoded (as in response_b64) so incidental substrings stay encoded.
            content_b64 = base64.b64encode(_answer_text(rx["response_b64"]).encode("utf-8")).decode("ascii")
            answers.append({"model_id": model_id, "cls": cls, "content_b64": content_b64})
        out.append({
            "i": x["i"],
            "question": x["item"]["question"],
            "answer": x["item"]["answer"],
            "source_url": (x["item"].get("source") or {}).get("url"),
            "answers": answers,
        })
    return out


def main() -> None:
    certs_dir = Path("site/certs")
    certs_dir.mkdir(parents=True, exist_ok=True)
    written_certs: set[str] = set()

    def emit_cert(name: str, cert: dict) -> str:
        rel = f"certs/{name}"
        (certs_dir / name).write_text(json.dumps(slim(cert), separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
        written_certs.add(name)
        return rel

    def emit_archival(cert_path: Path) -> str | None:
        sp = archival.find_sidecar(cert_path)
        if sp is None:
            return None
        name = sp.name
        (certs_dir / name).write_text(sp.read_text(encoding="utf-8"), encoding="utf-8")
        written_certs.add(name)
        return f"certs/{name}"

    rounds = []
    for rid in ("near-dev-40-r8", "near-dev-37-r7", "near-dev-96-r6", "near-dev-96-r5", "near-dev-155-r4", "near-dev-300-r3", "near-dev-60-r2", "near-dev-60-r1"):
        paired = []
        for p in sorted(glob.glob(f"examples/cert-{rid}-*.json")):
            if p.endswith(".archival.json"):
                continue
            c = json.loads(Path(p).read_text())
            paired.append((p, c))
        paired.sort(key=lambda pc: -pc[1]["run"]["total_score"])
        entries = []
        for p, c in paired:
            cert_file = emit_cert(Path(p).name, c)
            arch_file = emit_archival(Path(p))
            entries.append(_summary_entry(c, p, cert_file, recorded(rid, p), arch_file))
        c0 = paired[0][1]
        cap = c0["benchmark"]["policy"]["models"][c0["run"]["model_id"]]["max_tokens"]
        rounds.append({
            "id": rid,
            "cap": cap,
            "n": c0["benchmark"]["n"],
            "mode": _mode(c0),
            "encrypted": P.is_e2ee(c0["benchmark"]["policy"]),
            "reveals_count": len(c0["audit"]["reveals"]),
            "certs": entries,
            "reveals": _round_reveals([c for _, c in paired]),
        })

    hint_path = "examples/tampered/answer-hint.json"
    hint_cert = json.loads(Path(hint_path).read_text())
    hint_file = emit_cert("answer-hint.json", hint_cert)
    hint_entry = _summary_entry(hint_cert, hint_path, hint_file, None)

    for stale in certs_dir.glob("*.json"):
        if stale.name not in written_certs:
            stale.unlink()

    data = {
        "commit": subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip(),
        "generated_utc": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "registry": near.REGISTRY,
        "rpc": near.NETWORKS["testnet"],
        "supported": {"protocol": P.PROTOCOL, "template": P.TEMPLATE, "privacy": P.PRIVACY, "sampler": P.SAMPLER,
                      "allowed_settings": sorted(P.ALLOWED_SETTINGS),
                      "scorers": {name: sha for (name, sha) in P.SCORERS},
                      "template_v2": P.TEMPLATE_V2, "template_v3": P.TEMPLATE_V3, "tee_audit": P.TEE_AUDIT, "tee_asked": P.TEE_ASKED},
        "tee": {"pins": sorted(tee.pinned()), "outlayer": tee.tee_policy()["outlayer"], "v1_cutoff": tee.V1_CUTOFF,
                "grounders": tee.tee_policy()["grounders"], "ground_commits": tee.tee_policy()["ground_commits"], "ground_repo": tee.GROUND_REPO,
                "askers": [{"wasm_sha256": x["wasm_sha256"], "project": x["project"]} for x in tee.tee_policy().get("askers", [])],
                "asked_checkers": tee.tee_policy().get("asked_checkers", [])},
        "attested_models": sorted(owner.attestation_policy()["models"]),
        "attestation_policy": {"version": owner.attestation_policy()["version"],
                               "models": {m: {ch: {"os_image_hash": e["os_image_hash"], "os_measurements": e["os_measurements"]}
                                              for ch, e in v["compose_hashes"].items()}
                                          for m, v in owner.attestation_policy()["models"].items()}},
        "nras_jwks": {"version": attestation.pinned_nras_jwks().get("version"),
                      "issuer": attestation.pinned_nras_jwks().get("issuer"),
                      "keys": [{k: j[k] for k in ("kty", "crv", "kid", "x", "y")}
                               for j in attestation.pinned_nras_jwks().get("keys", [])]},
        "sigstore_cas": [c["rawBytes"]
                         for ca in json.loads(provenance.SIGSTORE_ROOT.read_text(encoding="utf-8")).get("certificateAuthorities", [])
                         for c in ca.get("certChain", {}).get("certificates", [])],
        "pccs": "https://pccs.phala.network",
        "rounds": rounds,
        "hint": hint_entry,
        "manifest": json.loads(Path("examples/tampered/manifest.json").read_text())["fixtures"],
        "hands": hands(),
    }
    hero_data = data.pop("hands")
    js = "window.FUIN = " + json.dumps(data, separators=(",", ":"), ensure_ascii=False) + ";\n"
    Path("site/data.js").write_text(js, encoding="utf-8")
    # Small file the page loads first: the hero's dot map plus the byte size of main-thread data.js, for real progress.
    sizes = {"data.js": Path("site/data.js").stat().st_size}
    Path("site/hero-data.js").write_text("window.FUIN_HERO = " + json.dumps({"hands": hero_data, "assets": sizes}, separators=(",", ":")) + ";\n", encoding="utf-8")
    certs_kb = sum((certs_dir / f).stat().st_size for f in written_certs) // 1024
    print(f"wrote site/data.js ({len(js) // 1024} KB; down from ~6.3 MB) + {len(written_certs)} lazy certs in site/certs/ ({certs_kb} KB); rounds {', '.join(r['id'] for r in rounds)}; commit {data['commit']}")


if __name__ == "__main__":
    main()
