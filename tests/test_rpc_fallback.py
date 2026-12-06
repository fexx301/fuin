"""Archival RPC retry/backoff, FUIN_TESTNET_RPC override, outage deferral, and tamper refusal while RPC is down."""
import base64
import copy
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
import json
from pathlib import Path
import threading

import requests

from fuin import attestation, near, provenance, verify

CERT_R1 = json.loads((Path(__file__).resolve().parents[1] / "examples/cert-near-dev-60-r1-qwen3.8-27b.json").read_text())


class R:
    def __init__(self, body, status=200, headers=None):
        self.body, self.status_code, self.headers = body, status, headers or {}

    def json(self):
        return self.body


def _cert_without_tee():
    c = copy.deepcopy(CERT_R1)
    c["run"].get("evidence", {}).pop("tee_score", None)
    return c


def _mock_rpc_result(cert: dict, method: str, params: dict) -> dict:
    """Serve exact NEAR JSON-RPC results consistent with `cert` for offline end-to-end verification tests."""
    reg, b, r, a = cert["registry"], cert["benchmark"], cert["run"], cert["audit"]
    if method == "query":
        rt = params["request_type"]
        if rt == "view_account":
            return {"code_hash": reg["code_hash"]}
        if rt == "view_access_key_list":
            return {"keys": []}
        if rt == "call_function" and params["method_name"] == "get_benchmark":
            runs = []
            for rr in a["round_runs"]:
                runs.append({
                    "model_id": rr["model_id"],
                    "run_index": rr["run_index"],
                    "run_root": rr["run_root"],
                    "total_score": rr["total_score"],
                    "commit_height": r["commit_height"] if (rr["model_id"] == r["model_id"] and rr["run_index"] == r["run_index"]) else b["seal_height"] + 1,
                })
            rec = {
                "owner": reg["owner"], "benchmark_id": b["id"],
                "root": b["root"], "n": b["n"], "policy_hash": b["policy_hash"],
                "models": b["models"], "seal_height": b["seal_height"],
                "close_height": a["close_height"], "runs": runs,
            }
            return {"result": list(json.dumps(rec).encode())}
    if method == "EXPERIMENTAL_tx_status":
        tx = params["tx_hash"]
        tx_map = {
            b["seal_tx"]: ("seal", b["seal_block_hash"], {
                "benchmark_id": b["id"], "root": b["root"], "n": b["n"],
                "policy_hash": b["policy_hash"], "models": b["models"],
            }),
            r["commit_tx"]: ("commit_run", "CommitBlockHash111111111111111111111111111111", {
                "benchmark_id": b["id"], "model_id": r["model_id"],
                "run_root": r["run_root"], "total_score": r["total_score"],
            }),
            a["close_tx"]: ("close_round", a["close_block_hash"], {"benchmark_id": b["id"]}),
        }
        mname, bhash, args = tx_map[tx]
        rid = f"rcpt-{mname}"
        action = {"FunctionCall": {"method_name": mname, "args": base64.b64encode(json.dumps(args).encode()).decode()}}
        return {
            "transaction": {"actions": [action]},
            "transaction_outcome": {"outcome": {"receipt_ids": [rid]}},
            "receipts": [],
            "receipts_outcome": [{
                "id": rid,
                "block_hash": bhash,
                "outcome": {"executor_id": reg["account"], "status": {"SuccessValue": ""}},
            }],
        }
    if method == "block":
        bid = params.get("block_id")
        if bid is None:
            return {"header": {"height": a["seed_height"] + 10, "hash": "FinalHash11111111111111111111111111111111111", "prev_height": a["seed_height"] + 9}}
        if bid == b["seal_block_hash"] or bid == b["seal_height"]:
            return {"header": {"height": b["seal_height"], "hash": b["seal_block_hash"], "prev_height": b["seal_height"] - 1}}
        if bid == "CommitBlockHash111111111111111111111111111111":
            return {"header": {"height": r["commit_height"], "hash": bid, "prev_height": r["commit_height"] - 1}}
        if bid == a["close_block_hash"] or bid == a["close_height"]:
            return {"header": {"height": a["close_height"], "hash": a["close_block_hash"], "prev_height": a["close_height"] - 1}}
        if bid == a["seed_height"] or bid == a["seed_block_hash"]:
            return {"header": {"height": a["seed_height"], "hash": a["seed_block_hash"], "prev_height": a["close_height"] + 1}}
    raise AssertionError(f"unexpected mock RPC: {method} {params}")


def _stub_attestation_ok(monkeypatch, cert: dict):
    signer = cert["run"]["items"][0]["signature"]["signing_address"].lower()
    monkeypatch.setattr(attestation, "check_report", lambda *a, **k: {
        "model": cert["run"]["model_id"], "signing_address": signer,
        "quote_status": "UpToDate", "nras_ok": True, "compose_hash": "a" * 64,
        "outcome": ("accepted",), "td": {"mr_td": "00"},
    })
    monkeypatch.setattr(provenance, "trace", lambda *a, **k: {
        "cm_quote_status": "UpToDate", "repo": "nearai/test",
        "services": [{
            "service": "s", "tag": "v1", "file": "a.yaml",
            "image": "nearaidev/vllm@sha256:" + "a" * 64,
            "model_path": cert["run"]["model_id"], "model_revision": "1234567890",
        }],
    })
    monkeypatch.setattr(provenance, "build_provenance", lambda *a, **k: None)


def test_no_deprecated_near_org_fallback():
    assert near.ARCHIVAL == ["https://archival-rpc.testnet.fastnear.com"]
    assert all("near.org" not in u for u in near.ARCHIVAL)


def test_throttled_then_ok_retries_same_endpoint_and_honors_retry_after(monkeypatch):
    seen, slept = [], []
    seq = [
        R({}, status=429, headers={"Retry-After": "5"}),
        R({"jsonrpc": "2.0", "error": {"code": -429, "message": "TOO_MANY_REQUESTS"}}),
        R({}, status=503, headers={"Retry-After": "7"}),
        requests.ConnectionError("connection reset"),
        R({"jsonrpc": "2.0", "result": {"ok": 1}}),
    ]

    def post(url, json, timeout):
        seen.append(url)
        nxt = seq.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    monkeypatch.delenv("FUIN_TESTNET_RPC", raising=False)
    monkeypatch.setitem(near.NETWORKS, "testnet", near.ARCHIVAL[0])
    monkeypatch.setattr(near.requests, "post", post)
    monkeypatch.setattr(near.time, "sleep", slept.append)
    assert near.rpc("block", {"finality": "final"}) == {"ok": 1}
    assert seen == [near.ARCHIVAL[0]] * 5
    assert slept == [5.0, 2.0, 7.0, 8.0]


def test_retry_after_http_date_is_honored(monkeypatch):
    slept = []
    hdr_date = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=12), usegmt=True)
    seq = [
        R({}, status=429, headers={"Retry-After": hdr_date}),
        R({"jsonrpc": "2.0", "result": {"ok": 2}}),
    ]
    monkeypatch.delenv("FUIN_TESTNET_RPC", raising=False)
    monkeypatch.setitem(near.NETWORKS, "testnet", near.ARCHIVAL[0])
    monkeypatch.setattr(near.requests, "post", lambda url, json, timeout: seq.pop(0))
    monkeypatch.setattr(near.time, "sleep", slept.append)
    assert near.rpc("block", {"finality": "final"}) == {"ok": 2}
    assert len(slept) == 1 and 8.0 <= slept[0] <= 15.0


def test_fuin_testnet_rpc_override_is_used_exclusively(monkeypatch):
    seen = []
    seq = [R({}, status=429), R({"jsonrpc": "2.0", "result": {"ok": 3}})]
    monkeypatch.setenv("FUIN_TESTNET_RPC", "https://custom-archival.example")
    monkeypatch.setattr(near.requests, "post", lambda url, json, timeout: seen.append(url) or seq.pop(0))
    monkeypatch.setattr(near.time, "sleep", lambda s: None)
    assert near.rpc("block", {"finality": "final"}) == {"ok": 3}
    assert seen == ["https://custom-archival.example", "https://custom-archival.example"]


def test_throttled_then_ok_full_verify(monkeypatch):
    """A full certificate verifies cleanly when FastNEAR throttles with 429 + Retry-After and 503 before answering."""
    cert = _cert_without_tee()
    _stub_attestation_ok(monkeypatch, cert)
    lock = threading.Lock()
    attempts_by_key: dict[str, int] = {}
    urls, slept = [], []

    def post(url, json, timeout):
        key = f"{json['method']}:{sorted(json['params'].items())}"
        with lock:
            urls.append(url)
            n = attempts_by_key.get(key, 0)
            attempts_by_key[key] = n + 1
        if n == 0:
            return R({}, status=429, headers={"Retry-After": "3"})
        if n == 1:
            return R({}, status=503)
        return R({"jsonrpc": "2.0", "result": _mock_rpc_result(cert, json["method"], json["params"])})

    monkeypatch.delenv("FUIN_TESTNET_RPC", raising=False)
    monkeypatch.setitem(near.NETWORKS, "testnet", near.ARCHIVAL[0])
    monkeypatch.setattr(near.requests, "post", post)
    monkeypatch.setattr(near.time, "sleep", slept.append)
    res = verify.verify(cert)
    assert res["outcome"] == "VERIFIED", res
    assert set(urls) == {near.ARCHIVAL[0]}
    assert 3.0 in slept


def test_exhausted_retries_return_evidence_unavailable_naming_override(monkeypatch):
    cert = _cert_without_tee()
    _stub_attestation_ok(monkeypatch, cert)
    urls = []
    monkeypatch.delenv("FUIN_TESTNET_RPC", raising=False)
    monkeypatch.setitem(near.NETWORKS, "testnet", near.ARCHIVAL[0])
    monkeypatch.setattr(near.requests, "post", lambda url, json, timeout: urls.append(url) or R({}, status=429, headers={"Retry-After": "2"}))
    monkeypatch.setattr(near.time, "sleep", lambda s: None)
    res = verify.verify(cert)
    assert (res["outcome"], res["code"]) == ("CANT_CERTIFY", "evidence_unavailable"), res
    assert "FUIN_TESTNET_RPC" in (res.get("detail") or "")
    assert len(urls) >= 10 and set(urls) == {near.ARCHIVAL[0]}


def test_tampered_cert_is_refused_while_rpc_is_down(monkeypatch):
    monkeypatch.delenv("FUIN_TESTNET_RPC", raising=False)
    monkeypatch.setitem(near.NETWORKS, "testnet", near.ARCHIVAL[0])
    monkeypatch.setattr(near.requests, "post", lambda url, json, timeout: R({}, status=429))
    monkeypatch.setattr(near.time, "sleep", lambda s: None)
    monkeypatch.setattr(attestation, "check_report", lambda *a, **k: {"model": "", "signing_address": "", "outcome": ("cant_certify", "evidence_unavailable")})
    monkeypatch.setattr(provenance, "trace", lambda *a, **k: None)

    c1 = _cert_without_tee()
    c1["run"]["total_score"] += 1
    r1 = verify.verify(c1)
    assert (r1["outcome"], r1["code"]) == ("REFUSED", "total_score_mismatch")

    c2 = _cert_without_tee()
    c2["run"]["items"][0]["signature"]["text"] += "x"
    r2 = verify.verify(c2)
    assert (r2["outcome"], r2["code"]) == ("REFUSED", "signature_text_mismatch")

    # Even a parallel-stage attestation refusal still wins as REFUSED while the RPC is exhausting retries with HTTP 429.
    monkeypatch.setattr(attestation, "check_report", lambda *a, **k: {"model": CERT_R1["run"]["model_id"], "signing_address": "0x0", "outcome": ("refused", "attestation_invalid")})
    r3 = verify.verify(_cert_without_tee())
    assert (r3["outcome"], r3["code"]) == ("REFUSED", "attestation_invalid")


def test_a_real_rpc_error_is_returned_not_retried(monkeypatch):
    calls = []
    monkeypatch.delenv("FUIN_TESTNET_RPC", raising=False)
    monkeypatch.setattr(near.requests, "post", lambda url, json, timeout: calls.append(url) or R({"error": {"name": "HANDLER_ERROR", "cause": {"name": "UNKNOWN_TRANSACTION"}}}))
    try:
        near.rpc("EXPERIMENTAL_tx_status", {"tx_hash": "x", "sender_account_id": "a.testnet"})
        raise AssertionError("expected RpcError")
    except near.RpcError:
        pass
    assert len(calls) == 1
