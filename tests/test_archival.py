"""Certificate v2 & archival evidence: schema, pinned policy/nras-jwks.json, offline integrity, fallback, tamper refusals."""
import base64
import copy
import glob
import gzip
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
import pytest
import requests

from fuin import archival, attestation as A, cli, near, provenance as P, verify

ROOT = Path(__file__).resolve().parents[1]
CERT_R1_PATH = ROOT / "examples/cert-near-dev-60-r1-qwen3.8-27b.json"
CERT_R1 = json.loads(CERT_R1_PATH.read_text(encoding="utf-8"))
ARCH_R1 = json.loads(CERT_R1_PATH.with_suffix(".archival.json").read_text(encoding="utf-8"))


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _sign_es384(priv, kid: str, claims: dict) -> str:
    hdr = {"alg": "ES384", "kid": kid}
    msg = f"{_b64u(json.dumps(hdr, separators=(',', ':')).encode())}.{_b64u(json.dumps(claims, separators=(',', ':')).encode())}"
    r_i, s_i = utils.decode_dss_signature(priv.sign(msg.encode(), ec.ECDSA(hashes.SHA384())))
    return f"{msg}.{_b64u(r_i.to_bytes(48, 'big') + s_i.to_bytes(48, 'big'))}"


def _mock_rpc_for(cert: dict):
    class R:
        def __init__(self, body, status=200):
            self.body, self.status_code, self.headers = body, status, {}

        def json(self):
            return self.body

    reg, b, r, a = cert["registry"], cert["benchmark"], cert["run"], cert["audit"]

    def post(url, json, timeout):
        method, params = json["method"], json["params"]
        if method == "query":
            rt = params["request_type"]
            if rt == "view_account":
                res = {"code_hash": reg["code_hash"]}
            elif rt == "view_access_key_list":
                res = {"keys": []}
            elif rt == "call_function" and params["method_name"] == "get_benchmark":
                runs = [{
                    "model_id": rr["model_id"], "run_index": rr["run_index"],
                    "run_root": rr["run_root"], "total_score": rr["total_score"],
                    "commit_height": r["commit_height"] if (rr["model_id"] == r["model_id"] and rr["run_index"] == r["run_index"]) else b["seal_height"] + 1,
                } for rr in a["round_runs"]]
                rec = {"owner": reg["owner"], "benchmark_id": b["id"], "root": b["root"], "n": b["n"],
                       "policy_hash": b["policy_hash"], "models": b["models"], "seal_height": b["seal_height"],
                       "close_height": a["close_height"], "runs": runs}
                res = {"result": list(__import__("json").dumps(rec).encode())}
            else:
                raise AssertionError(params)
        elif method == "EXPERIMENTAL_tx_status":
            tx_map = {
                b["seal_tx"]: ("seal", b["seal_block_hash"], {"benchmark_id": b["id"], "root": b["root"], "n": b["n"], "policy_hash": b["policy_hash"], "models": b["models"]}),
                r["commit_tx"]: ("commit_run", "CommitBlockHash111111111111111111111111111111", {"benchmark_id": b["id"], "model_id": r["model_id"], "run_root": r["run_root"], "total_score": r["total_score"]}),
                a["close_tx"]: ("close_round", a["close_block_hash"], {"benchmark_id": b["id"]}),
            }
            mname, bhash, args = tx_map[params["tx_hash"]]
            rid = f"rcpt-{mname}"
            action = {"FunctionCall": {"method_name": mname, "args": base64.b64encode(__import__("json").dumps(args).encode()).decode()}}
            res = {"transaction": {"actions": [action]}, "transaction_outcome": {"outcome": {"receipt_ids": [rid]}},
                   "receipts": [], "receipts_outcome": [{"id": rid, "block_hash": bhash, "outcome": {"executor_id": reg["account"], "status": {"SuccessValue": ""}}}]}
        elif method == "block":
            bid = params.get("block_id")
            if bid is None:
                res = {"header": {"height": a["seed_height"] + 10, "hash": "FinalHash11111111111111111111111111111111111", "prev_height": a["seed_height"] + 9}}
            elif bid in (b["seal_block_hash"], b["seal_height"]):
                res = {"header": {"height": b["seal_height"], "hash": b["seal_block_hash"], "prev_height": b["seal_height"] - 1}}
            elif bid == "CommitBlockHash111111111111111111111111111111":
                res = {"header": {"height": r["commit_height"], "hash": bid, "prev_height": r["commit_height"] - 1}}
            elif bid in (a["close_block_hash"], a["close_height"]):
                res = {"header": {"height": a["close_height"], "hash": a["close_block_hash"], "prev_height": a["close_height"] - 1}}
            elif bid in (a["seed_height"], a["seed_block_hash"]):
                res = {"header": {"height": a["seed_height"], "hash": a["seed_block_hash"], "prev_height": a["close_height"] + 1}}
            else:
                raise AssertionError(params)
        else:
            raise AssertionError((method, params))
        return R({"jsonrpc": "2.0", "result": res})

    return post


def test_every_published_cert_has_valid_archival_sidecar_offline():
    """All 23 published certificates have sidecars whose TDX, NRAS (against pinned policy/nras-jwks.json),
    compose files and SLSA bundles verify locally with zero network access."""
    certs = sorted(p for p in glob.glob(str(ROOT / "examples/cert-*.json")) if not p.endswith(".archival.json"))
    assert len(certs) == 23
    for cp in certs:
        p = Path(cp)
        sp = archival.find_sidecar(p)
        assert sp is not None, f"missing sidecar for {p.name}"
        cert = json.loads(p.read_text(encoding="utf-8"))
        arch = json.loads(sp.read_text(encoding="utf-8"))
        archival.validate_archival(arch, lambda c, w: (_ for _ in ()).throw(AssertionError(w)) if not c else None,
                                   lambda: (_ for _ in ()).throw(AssertionError("refused")))
        code, detail = archival.verify_archival_integrity(cert, arch)
        assert code is None, (p.name, code, detail)


@pytest.mark.parametrize("fixture_name,expected_code", [
    ("archival-forged-nvidia-keys.json", "attestation_invalid"),
    ("archival-edited-collateral.json", "attestation_invalid"),
    ("archival-edited-compose.json", "attestation_invalid"),
    ("archival-swapped-slsa.json", "provenance_invalid"),
])
def test_archival_tamper_fixtures_refused_offline_live_and_archival(monkeypatch, fixture_name, expected_code):
    """All 4 archival tamper fixtures are refused offline in both live mode and --archival mode."""
    monkeypatch.setattr(requests, "get", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no network")))
    monkeypatch.setattr(requests, "post", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no network")))
    cert = json.loads((ROOT / "examples/tampered" / fixture_name).read_text(encoding="utf-8"))
    for archival_only in (False, True):
        res = verify.verify(cert, archival_only=archival_only)
        assert (res["outcome"], res["code"]) == ("REFUSED", expected_code), (fixture_name, archival_only, res)


def test_forged_nvidia_token_variants_are_all_refused(monkeypatch):
    """Never trust keys from a certificate, unpinned kids, forged signatures for pinned kids, or expired fetch times."""
    monkeypatch.setattr(requests, "get", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no network")))
    monkeypatch.setattr(requests, "post", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no network")))
    t = int(ARCH_R1["nras"]["fetched_at"])
    base_claims = {"iss": A.NRAS_ISSUER, "nbf": t - 60, "exp": t + 3600,
                   "eat_nonce": CERT_R1["run"]["preflight_nonce"], "x-nvidia-overall-att-result": True}
    priv = ec.generate_private_key(ec.SECP384R1())
    pinned_kid = A.pinned_nras_jwks()["keys"][0]["kid"]

    # 1. Unknown kid (no embedded jwks): offline it can't be told apart from a genuine key not pinned yet, so it is
    #    unapproved (CAN'T CERTIFY), never VERIFIED; tampering anywhere else in the archive still refuses.
    c1 = {**copy.deepcopy(CERT_R1), "version": 2, "archival": copy.deepcopy(ARCH_R1)}
    c1["archival"]["nras"] = {"fetched_at": t, "token": _sign_es384(priv, "unpinned-forged-kid", base_claims)}
    res1 = verify.verify(c1, archival_only=True)
    assert (res1["outcome"], res1["code"]) == ("CANT_CERTIFY", "nras_key_unapproved"), res1
    c1t = copy.deepcopy(c1)
    k1 = next(iter(c1t["archival"]["tdx_collaterals"]))
    tcb = json.loads(c1t["archival"]["tdx_collaterals"][k1]["collateral"]["tcb_info"])
    tcb["tcbEvaluationDataNumber"] = int(tcb.get("tcbEvaluationDataNumber", 0)) + 1
    c1t["archival"]["tdx_collaterals"][k1]["collateral"]["tcb_info"] = json.dumps(tcb, separators=(",", ":"))
    res1t = verify.verify(c1t, archival_only=True)
    assert (res1t["outcome"], res1t["code"]) == ("REFUSED", "attestation_invalid"), res1t

    # 2. Real pinned kid from policy/nras-jwks.json, but signed with attacker's private key
    c2 = {**copy.deepcopy(CERT_R1), "version": 2, "archival": copy.deepcopy(ARCH_R1)}
    c2["archival"]["nras"] = {"fetched_at": t, "token": _sign_es384(priv, pinned_kid, base_claims)}
    assert (verify.verify(c2, archival_only=True)["outcome"], verify.verify(c2, archival_only=True)["code"]) == ("REFUSED", "attestation_invalid")

    # 3. Genuine archived token, but fetched_at shifted far outside its [nbf, exp] validity window
    c3 = {**copy.deepcopy(CERT_R1), "version": 2, "archival": copy.deepcopy(ARCH_R1)}
    c3["archival"]["nras"]["fetched_at"] = t + 86400 * 30
    assert (verify.verify(c3, archival_only=True)["outcome"], verify.verify(c3, archival_only=True)["code"]) == ("REFUSED", "attestation_invalid")

    # 4. v1 certificate rejects inline archival field
    c4 = {**copy.deepcopy(CERT_R1), "archival": copy.deepcopy(ARCH_R1)}
    assert (verify.verify(c4)["outcome"], verify.verify(c4)["code"]) == ("REFUSED", "certificate_invalid")

    # 5. pck_certificate_chain is forbidden inside archival.tdx_collaterals
    c5 = {**copy.deepcopy(CERT_R1), "version": 2, "archival": copy.deepcopy(ARCH_R1)}
    k0 = next(iter(c5["archival"]["tdx_collaterals"]))
    c5["archival"]["tdx_collaterals"][k0]["collateral"]["pck_certificate_chain"] = "-----BEGIN CERTIFICATE-----\n"
    assert (verify.verify(c5)["outcome"], verify.verify(c5)["code"]) == ("REFUSED", "certificate_invalid")


def test_full_archival_verify_uses_zero_external_http_and_prints_as_of_verdict(monkeypatch, capsys):
    """--archival verifies TDX, NRAS, compose and SLSA strictly from archival evidence; only NEAR RPC is called."""
    cert = copy.deepcopy(CERT_R1)
    cert["run"].get("evidence", {}).pop("tee_score", None)
    monkeypatch.setattr(requests, "get", lambda *a, **k: (_ for _ in ()).throw(AssertionError("unexpected live GET")))
    monkeypatch.setattr(A, "_collateral", lambda *a, **k: (_ for _ in ()).throw(AssertionError("unexpected Intel PCS call")))
    monkeypatch.setattr(near.requests, "post", _mock_rpc_for(cert))

    res = verify.verify(cert, archival=ARCH_R1, archival_only=True)
    assert res["outcome"] == "VERIFIED", res
    assert res["archival"]["services"] == ["compose", "nras", "tdx"]
    assert res["archival"]["as_of"].endswith("Z")
    assert verify.ARCHIVAL_LIMIT in res["limits"]
    assert verify.ARCHIVAL_NRAS_LIMIT in res["limits"]
    assert verify.ARCHIVAL_NEAR_LIMIT in res["limits"]

    cli._print_verdict("cert.json", res)
    out = capsys.readouterr().out
    assert f"cert.json: VERIFIED (archival, evidence as of {res['archival']['as_of']})" in out


def test_live_mode_falls_back_to_archival_sidecar_on_outage(monkeypatch):
    """When Intel PCS, NVIDIA NRAS and GitHub are all down, default live verify falls back to archival evidence."""
    cert = copy.deepcopy(CERT_R1)
    cert["run"].get("evidence", {}).pop("tee_score", None)
    rpc_mock = _mock_rpc_for(cert)

    def post(url, *a, **k):
        if "nras.attestation.nvidia.com" in url:
            raise requests.ConnectionError("NRAS down")
        return rpc_mock(url, *a, **k)

    async def pcs_down(quote):
        raise ValueError("error sending request to Intel PCS")

    monkeypatch.setattr(near.requests, "post", post)
    monkeypatch.setattr(requests, "get", lambda *a, **k: (_ for _ in ()).throw(requests.ConnectionError("GitHub/Docker down")))
    monkeypatch.setattr(A, "_collateral", pcs_down)
    monkeypatch.setattr(A, "_pcs_reachable", lambda: False)
    monkeypatch.setattr(A.time, "sleep", lambda s: None)

    res = verify.verify(cert, archival=ARCH_R1, archival_only=False)
    assert res["outcome"] == "VERIFIED", res
    assert set(res["archival"]["services"]) >= {"tdx", "nras", "compose"}
    assert verify.ARCHIVAL_LIMIT in res["limits"]
    assert verify.ARCHIVAL_NRAS_LIMIT in res["limits"]
    assert verify.ARCHIVAL_NEAR_LIMIT in res["limits"]


def test_live_mode_does_not_fall_back_when_nras_rejects_with_4xx(monkeypatch):
    """NRAS answering 400 rejected the evidence (it is not down): live mode must not replace that with the archived token."""
    cert = copy.deepcopy(CERT_R1)
    cert["run"].get("evidence", {}).pop("tee_score", None)
    rpc_mock = _mock_rpc_for(cert)

    def post(url, *a, **k):
        if "nras.attestation.nvidia.com" in url:
            r = requests.Response()
            r.status_code, r.url, r._content = 400, url, b'{"error":"evidence rejected"}'
            return r
        return rpc_mock(url, *a, **k)

    monkeypatch.setattr(near.requests, "post", post)
    monkeypatch.setattr(A.time, "sleep", lambda s: None)
    live = verify.verify(cert, archival=ARCH_R1, archival_only=False)
    assert (live["outcome"], live["code"]) == ("CANT_CERTIFY", "evidence_unavailable"), live
    assert "nras" not in ((live.get("archival") or {}).get("services") or [])
    arch = verify.verify(cert, archival=ARCH_R1, archival_only=True)
    assert arch["outcome"] == "VERIFIED", arch


def test_archival_only_without_sidecar_defers_as_evidence_unavailable(monkeypatch):
    """Missing archival evidence in --archival mode is CAN'T CERTIFY evidence_unavailable, never REFUSED."""
    cert = copy.deepcopy(CERT_R1)
    cert["run"].get("evidence", {}).pop("tee_score", None)
    monkeypatch.setattr(near.requests, "post", _mock_rpc_for(cert))
    res = verify.verify(cert, archival=None, archival_only=True)
    assert (res["outcome"], res["code"]) == ("CANT_CERTIFY", "evidence_unavailable"), res


def test_filter_cli_certs_and_compose_bomb_guard():
    assert archival.filter_cli_certs(["examples/a.json", "examples/a.archival.json"]) == ["examples/a.json"]
    assert archival.filter_cli_certs(["examples/a.archival.json"]) == ["examples/a.archival.json"]
    bomb = "gz:" + base64.b64encode(gzip.compress(b"A" * (archival.MAX_COMPOSE_BYTES + 1024))).decode("ascii")
    with pytest.raises(ValueError, match="exceeds limit"):
        archival.decode_compose_entry(bomb)
