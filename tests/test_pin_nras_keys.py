"""scripts/pin_nras_keys.py pins a key only when NVIDIA's live key set lists it and the archived token verifies under it."""
import base64
import copy
import importlib.util
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
import pytest

from fuin import attestation as A

ROOT = Path(__file__).resolve().parents[1]
CERT = ROOT / "examples/cert-near-dev-60-r1-qwen3.8-27b.json"
spec = importlib.util.spec_from_file_location("pin_nras_keys", ROOT / "scripts/pin_nras_keys.py")
pin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pin)


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _jwk(priv, kid):
    n = priv.public_key().public_numbers()
    return {"kty": "EC", "crv": "P-384", "kid": kid, "x": _b64u(n.x.to_bytes(48, "big")), "y": _b64u(n.y.to_bytes(48, "big"))}


def _token(priv, kid, nonce, t):
    claims = {"iss": A.NRAS_ISSUER, "nbf": t - 60, "exp": t + 3600, "eat_nonce": nonce, "x-nvidia-overall-att-result": True}
    msg = f"{_b64u(json.dumps({'alg': 'ES384', 'kid': kid}).encode())}.{_b64u(json.dumps(claims).encode())}"
    r, s = utils.decode_dss_signature(priv.sign(msg.encode(), ec.ECDSA(hashes.SHA384())))
    return f"{msg}.{_b64u(r.to_bytes(48, 'big') + s.to_bytes(48, 'big'))}"


@pytest.fixture
def setup(tmp_path, monkeypatch):
    pol = tmp_path / "nras-jwks.json"
    pol.write_text(A.NRAS_JWKS_POLICY.read_text())
    monkeypatch.setattr(A, "NRAS_JWKS_POLICY", pol)
    cert = tmp_path / "c.json"
    cert.write_text(CERT.read_text())
    arch = json.loads(CERT.with_suffix(".archival.json").read_text())
    nonce, t = json.loads(CERT.read_text())["run"]["preflight_nonce"], int(arch["nras"]["fetched_at"])
    live = {"keys": []}

    class R:
        def raise_for_status(self): pass
        def json(self): return live
    monkeypatch.setattr(pin.requests, "get", lambda *a, **k: R())

    def archive(token):
        a = copy.deepcopy(arch); a["nras"]["token"] = token
        (tmp_path / "c.archival.json").write_text(json.dumps(a))
        return tmp_path / "c.archival.json"
    return pol, live, archive, nonce, t


def test_pins_a_key_nvidia_lists_and_that_verifies_the_archive(setup):
    pol, live, archive, nonce, t = setup
    priv = ec.generate_private_key(ec.SECP384R1())
    live["keys"].append(_jwk(priv, "nv-new-kid"))
    before = json.loads(pol.read_text())["keys"]
    assert pin.main([str(archive(_token(priv, "nv-new-kid", nonce, t)))]) == 0
    after = json.loads(pol.read_text())["keys"]
    assert after[:len(before)] == before and after[-1] == _jwk(priv, "nv-new-kid")  # appended, nothing else touched


def test_refuses_a_key_nvidia_does_not_list(setup):
    pol, live, archive, nonce, t = setup
    priv = ec.generate_private_key(ec.SECP384R1())
    before = pol.read_text()
    assert pin.main([str(archive(_token(priv, "nv-invented-kid", nonce, t)))]) == 1
    assert pol.read_text() == before


def test_refuses_when_the_token_does_not_verify_under_nvidias_key(setup):
    pol, live, archive, nonce, t = setup
    nvidia, attacker = ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP384R1())
    live["keys"].append(_jwk(nvidia, "nv-real-kid"))
    before = pol.read_text()
    assert pin.main([str(archive(_token(attacker, "nv-real-kid", nonce, t)))]) == 1  # right kid, wrong signer
    assert pol.read_text() == before
