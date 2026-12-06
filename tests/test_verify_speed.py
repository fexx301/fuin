"""Unit tests for verification speedups: HTTP pooling, FMSPC collateral cache, compose cache, parallel precedence, --workers, coincurve."""
import copy
import hashlib
import json
import time
from pathlib import Path

import dcap_qvl
import eth_keys
import pytest

from fuin import _http, attestation as A, cli, near, owner, provenance as P, verify

ROOT = Path(__file__).resolve().parents[1]
REPORT = json.loads((ROOT / "tests/fixtures/qwen-report.json").read_text())
CERT_R1 = json.loads((ROOT / "examples/cert-near-dev-60-r1-qwen3.8-27b.json").read_text())


def test_coincurve_backend_is_active():
    assert "CoinCurve" in type(eth_keys.keys.backend).__name__


def test_http_uses_shared_session_and_respects_monkeypatch(monkeypatch):
    seen = []
    monkeypatch.setattr(_http.SESSION, "get", lambda url, **kw: seen.append(("session", url)) or "s-ok")
    assert _http.get("https://example.invalid") == "s-ok"
    assert seen == [("session", "https://example.invalid")]

    monkeypatch.setattr(_http.requests, "get", lambda url, **kw: seen.append(("patched", url)) or "p-ok")
    assert _http.get("https://example.invalid") == "p-ok"
    assert seen[-1] == ("patched", "https://example.invalid")


def test_tdx_collateral_is_cached_by_fmspc_not_quote(monkeypatch, tmp_path):
    """Two distinct quotes on the same (quote_type, fmspc, ca) share one Intel collateral fetch."""
    calls = []

    seen_chains = []

    class FakeColl:
        tcb_info = json.dumps({"nextUpdate": "2099-01-01T00:00:00Z"})

        def __init__(self, pck="orig"):
            self.pck = pck

        def to_json(self):
            return json.dumps({"tcb_info": self.tcb_info, "pck_certificate_chain": self.pck})

    async def fake_fetch(url, raw):
        calls.append(len(raw))
        return FakeColl("from-fetch")

    class FakeRes:
        status = "UpToDate"
        advisory_ids = []

        def to_json(self):
            return json.dumps({"report": {"TD10": {"mr_td": "00" * 48}}})

    def fake_from_json(s):
        d = json.loads(s)
        seen_chains.append(d["pck_certificate_chain"])
        return FakeColl(d["pck_certificate_chain"])

    monkeypatch.setenv("FUIN_CACHE_DIR", str(tmp_path))
    monkeypatch.setattr(dcap_qvl, "get_collateral", fake_fetch)
    monkeypatch.setattr(dcap_qvl, "verify", lambda raw, coll, now: FakeRes())
    monkeypatch.setattr(dcap_qvl.QuoteCollateralV3, "from_json", staticmethod(fake_from_json))

    # Two quotes from different machines on the same FMSPC: share Intel PCS collateral, each keeps its own PCK cert chain.
    q_model = REPORT["intel_quote"]
    q_cm = REPORT["compose_manager_attestation"]["quote"]
    assert q_model != q_cm
    assert A.verify_quote(q_model)[0] == "UpToDate"
    assert A.verify_quote(q_cm)[0] == "UpToDate"
    assert len(calls) == 1  # shared via in-memory FMSPC cache
    assert len(seen_chains) == 1 and "BEGIN CERTIFICATE" in seen_chains[0]

    # Clearing memory cache still hits the disk cache under FUIN_CACHE_DIR and substitutes the quote's own cert chain.
    A._COLLATERAL_MEM.clear()
    assert A.verify_quote(q_cm)[0] == "UpToDate"
    assert len(calls) == 1
    assert len(seen_chains) == 2


def test_compose_file_cache_always_checks_file_sha256(monkeypatch, tmp_path):
    """Cached compose files skip duplicate HTTP fetches, but a mismatched file_sha256 is STILL refused."""
    raw = (
        b"services:\n"
        b"  s:\n"
        b"    image: nearaidev/vllm@sha256:" + b"a" * 64 + b"\n"
        b"    command: vllm serve Qwen/Qwen3.8-27B --served-model-name Qwen/Qwen3.8-27B --revision 12345678\n"
    )
    good_sha = hashlib.sha256(raw).hexdigest()
    fetches = []

    class Resp:
        status_code = 200
        content = raw

        def raise_for_status(self):
            pass

    monkeypatch.setenv("FUIN_CACHE_DIR", str(tmp_path))
    monkeypatch.setattr(_http, "get", lambda url, **kw: fetches.append(url) or Resp())

    rep = copy.deepcopy(REPORT)
    cma = rep["compose_manager_attestation"]
    action = {"action": "compose_up", "tag": "v1", "commit": "1" * 40, "file": "prod/a.yaml", "file_sha256": good_sha, "services": ["s"]}
    cma["actions"] = [action]
    ah = hashlib.sha256(P.canonical_actions(cma["actions"])).hexdigest()
    cma["actions_hash"] = ah
    cma["report_data"] = ah + rep["request_nonce"]
    td = {"mr_td": "a", "rt_mr0": "b", "rt_mr1": "c", "rt_mr2": "d", "mr_config_id": "e", "rt_mr3": "f", "report_data": cma["report_data"]}
    monkeypatch.setattr(A, "verify_quote", lambda q: ("UpToDate", [], td))

    # First trace fetches once; second trace hits memory cache; third (after clearing memory) hits disk cache.
    tr1 = P.trace(rep, rep["request_nonce"], td)
    tr2 = P.trace(rep, rep["request_nonce"], td)
    P._COMPOSE_BYTES.clear()
    tr3 = P.trace(rep, rep["request_nonce"], td)
    assert tr1 == tr2 == tr3 and len(fetches) == 1

    # Tampered file_sha256 on the SAME cached (repo, commit, file) MUST still be refused!
    bad = copy.deepcopy(rep)
    bad["compose_manager_attestation"]["actions"][0]["file_sha256"] = "0" * 64
    ah2 = hashlib.sha256(P.canonical_actions(bad["compose_manager_attestation"]["actions"])).hexdigest()
    bad["compose_manager_attestation"]["actions_hash"] = ah2
    bad["compose_manager_attestation"]["report_data"] = ah2 + bad["request_nonce"]
    td2 = {**td, "report_data": bad["compose_manager_attestation"]["report_data"]}
    monkeypatch.setattr(A, "verify_quote", lambda q: ("UpToDate", [], td2))
    with pytest.raises(P.TraceInvalid, match="sha256"):
        P.trace(bad, bad["request_nonce"], td2)


def test_parallel_verify_preserves_refused_over_cant_certify(monkeypatch):
    """Even when attestation defers (slow or fast), a registry refusal in parallel still wins as REFUSED."""
    def slow_unapproved(*a, **k):
        time.sleep(0.05)
        return {"model": CERT_R1["run"]["model_id"], "signing_address": "0x0", "outcome": ("cant_certify", "measurement_unapproved")}

    monkeypatch.setattr(A, "check_report", slow_unapproved)
    monkeypatch.setattr(A, "verify_quote", lambda q: (_ for _ in ()).throw(RuntimeError("offline")))
    monkeypatch.setattr(near, "rpc", lambda *a, **k: (_ for _ in ()).throw(near.RpcError("offline")))
    monkeypatch.setattr(near, "code_hash", lambda acct: near.REGISTRY["code_hash"])
    monkeypatch.setattr(near, "view", lambda *a, **k: {
        "root": CERT_R1["benchmark"]["root"], "n": CERT_R1["benchmark"]["n"], "policy_hash": CERT_R1["benchmark"]["policy_hash"],
        "models": CERT_R1["benchmark"]["models"], "seal_height": CERT_R1["benchmark"]["seal_height"] + 999,
        "close_height": CERT_R1["audit"]["close_height"], "runs": [],
    })
    monkeypatch.setattr(near, "tx_receipt", lambda *a, **k: {"block_height": 1, "block_hash": "h", "args": {}})
    monkeypatch.setattr(near, "access_key_count", lambda acct: 0)
    monkeypatch.setattr(near, "final_height", lambda: 10**9)
    monkeypatch.setattr(near, "block", lambda h: {"height": h, "hash": "h", "prev_height": h - 1})

    res = verify.verify(copy.deepcopy(CERT_R1))
    assert (res["outcome"], res["code"]) == ("REFUSED", "record_mismatch")


def test_parallel_verify_refused_beats_unexpected_exception(monkeypatch):
    """If one parallel group raises an unexpected exception (e.g. KeyError) and another raises Refused, REFUSED wins."""
    monkeypatch.setattr(A, "check_report", lambda *a, **k: (_ for _ in ()).throw(KeyError("boom")))
    monkeypatch.setattr(A, "verify_quote", lambda q: (_ for _ in ()).throw(RuntimeError("offline")))
    monkeypatch.setattr(near, "rpc", lambda *a, **k: (_ for _ in ()).throw(near.RpcError("offline")))
    monkeypatch.setattr(near, "code_hash", lambda acct: near.REGISTRY["code_hash"])
    monkeypatch.setattr(near, "view", lambda *a, **k: {
        "root": CERT_R1["benchmark"]["root"], "n": CERT_R1["benchmark"]["n"], "policy_hash": CERT_R1["benchmark"]["policy_hash"],
        "models": CERT_R1["benchmark"]["models"], "seal_height": CERT_R1["benchmark"]["seal_height"] + 999,
        "close_height": CERT_R1["audit"]["close_height"], "runs": [],
    })
    monkeypatch.setattr(near, "tx_receipt", lambda *a, **k: {"block_height": 1, "block_hash": "h", "args": {}})
    monkeypatch.setattr(near, "access_key_count", lambda acct: 0)
    monkeypatch.setattr(near, "final_height", lambda: 10**9)
    monkeypatch.setattr(near, "block", lambda h: {"height": h, "hash": "h", "prev_height": h - 1})

    # Group 1 (attest) raises KeyError while Group 2 (registry) raises Refused -> REFUSED wins
    res = verify.verify(copy.deepcopy(CERT_R1))
    assert (res["outcome"], res["code"]) == ("REFUSED", "record_mismatch")

    # Reverse: Group 1 raises Refused (after delay) while Group 2 raises KeyError -> REFUSED still wins
    def slow_refused(*a, **k):
        time.sleep(0.05)
        return {"model": CERT_R1["run"]["model_id"], "signing_address": "0x0", "outcome": ("refused", "attestation_invalid")}

    monkeypatch.setattr(A, "check_report", slow_refused)
    monkeypatch.setattr(near, "view", lambda *a, **k: (_ for _ in ()).throw(KeyError("boom")))
    res2 = verify.verify(copy.deepcopy(CERT_R1))
    assert (res2["outcome"], res2["code"]) == ("REFUSED", "attestation_invalid")

    # When NO group raises Refused, unexpected KeyError still produces CANT_CERTIFY verifier_error
    monkeypatch.setattr(A, "check_report", lambda *a, **k: (_ for _ in ()).throw(KeyError("boom")))
    monkeypatch.setattr(near, "view", lambda *a, **k: (_ for _ in ()).throw(near.RpcError("offline")))
    res3 = verify.verify(copy.deepcopy(CERT_R1))
    assert (res3["outcome"], res3["code"]) == ("CANT_CERTIFY", "verifier_error")
    assert "KeyError" in (res3.get("detail") or "")


def test_cli_verify_workers_preserves_order_and_exit_precedence(monkeypatch, tmp_path, capsys):
    p1, p2, p3 = tmp_path / "a.json", tmp_path / "b.json", tmp_path / "c.json"
    for p, tag in ((p1, "ok"), (p2, "cant"), (p3, "bad")):
        p.write_text(json.dumps({"tag": tag}))

    def fake_verify(cert):
        tag = cert["tag"]
        if tag == "ok":
            time.sleep(0.05)  # finishes last despite being first in argv
            return {"outcome": "VERIFIED", "checks": [], "warnings": [], "scope": "s", "limits": []}
        if tag == "cant":
            return {"outcome": "CANT_CERTIFY", "code": "evidence_unavailable", "checks": [], "warnings": []}
        return {"outcome": "REFUSED", "code": "record_mismatch", "checks": [], "warnings": []}

    monkeypatch.setattr(verify, "verify", fake_verify)
    rc = cli.main(["verify", "--json", "--workers", "3", str(p1), str(p2), str(p3)])
    lines = [json.loads(x) for x in capsys.readouterr().out.strip().splitlines()]
    assert [x["cert"] for x in lines] == [str(p1), str(p2), str(p3)]
    assert [x["outcome"] for x in lines] == ["VERIFIED", "CANT_CERTIFY", "REFUSED"]
    assert rc == 1  # REFUSED outranks CANT_CERTIFY


def test_retry_after_zero_does_not_collapse_rpc_backoff(monkeypatch):
    """FastNEAR returns HTTP 429 with Retry-After: 0; rpc() must keep exponential backoff instead of tight-looping."""
    slept = []

    class R429:
        status_code = 429
        headers = {"Retry-After": "0"}
        text = '{"error":{"code":-429,"message":"Rate limits exceeded"}}'

    class R200:
        status_code = 200
        headers = {}
        text = ""

        def json(self):
            return {"jsonrpc": "2.0", "result": {"ok": 1}}

    calls = 0

    def post(url, json, timeout):
        nonlocal calls
        calls += 1
        return R429() if calls <= 2 else R200()

    monkeypatch.setenv("FUIN_TESTNET_RPC", "https://example.invalid")
    monkeypatch.setattr(near.requests, "post", post)
    monkeypatch.setattr(near.time, "sleep", lambda s: slept.append(s))
    assert near.rpc("block", {"finality": "final"}) == {"ok": 1}
    assert slept == [1, 2]
