"""Tests for owner-workflow speed and hardening: pooled inference sessions, append-only run journal,
0600 private/ permissions, cross-platform round locks, and `fuin ask-setup`."""
import base64
import json
import os
import stat
import sys
import types

import pytest
import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from fuin import asker, cli, inference, near, owner, tee, tooling
from fuin import policy as P


def _seed_state(tmp_path, monkeypatch, n=20):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(owner, "PRIVATE", tmp_path / "private")
    items = [
        {"item": {"question": f"q{i}? Answer with the number only.", "answer": str(i), "answer_type": "numeric", "request_nonce": "ab" * 32},
         "salt": "cd" * 32}
        for i in range(n)
    ]
    st = {
        "benchmark_id": "bench1",
        "owner": "o.testnet",
        "items": items,
        "policy": P.make_policy(n, {"m": {"max_tokens": 64, "temperature": 0}}),
        "runs": {"m": {"preflight_nonce": "00" * 32, "model_report": {}, "signer": "0xabc", "rows": [], "attempt_log": []}},
    }
    owner.save(st)
    return st


def test_inference_uses_pooled_keepalive_session_and_fast_sig_backoff(monkeypatch):
    monkeypatch.setenv("NEARAI_API_KEY", "test-key")
    seen = []

    class Resp:
        def __init__(self, status=200, body=None):
            self.status_code = status
            self._body = body or {}
            self.content = json.dumps(self._body).encode()

        def raise_for_status(self):
            pass

        def json(self):
            return self._body

    monkeypatch.setattr(inference.SESSION, "post", lambda url, **kw: seen.append(("post", url)) or Resp(200, {"id": "c1"}))
    raw, parsed = inference.complete(b"{}")
    assert parsed == {"id": "c1"} and seen[-1][0] == "post"

    # Reject-all cookie policy prevents cross-thread cookie-jar races
    assert list(inference.SESSION.cookies.get_policy().allowed_domains()) == []

    # fetch_signature uses SESSION.get and backs off starting at 0.25 s instead of 1 + t
    slept = []
    calls = 0

    def fake_get(url, **kw):
        nonlocal calls
        calls += 1
        seen.append(("get", url))
        return Resp(404) if calls < 3 else Resp(200, {"signature": "0x1"})

    monkeypatch.setattr(inference.SESSION, "get", fake_get)
    monkeypatch.setattr(inference.time, "sleep", lambda s: slept.append(s))
    assert inference.fetch_signature("c1", "m") == {"signature": "0x1"}
    assert slept == [0.25, 0.5]

    # Monkeypatching requests.get still overrides SESSION.get for tests
    monkeypatch.setattr(requests, "get", lambda url, **kw: Resp(200, {"patched": True}))
    assert inference.model_report("m", "00" * 32) == {"patched": True}


def test_owner_run_uses_append_only_journal_instead_of_rewriting_state_json(tmp_path, monkeypatch):
    _seed_state(tmp_path, monkeypatch, n=30)
    writes = []
    orig_write = owner.write_private

    def counting_write(path, text):
        if path.name == "state.json":
            writes.append(len(text))
        return orig_write(path, text)

    def complete(req, extra=None):
        q = json.loads(req)["messages"][0]["content"]
        i = int(q[1:q.index("?")])
        body = json.dumps({"id": f"c{i}", "choices": [{"finish_reason": "stop", "message": {"content": str(i)}}]}).encode()
        return body, json.loads(body)

    monkeypatch.setattr(owner, "write_private", counting_write)
    monkeypatch.setattr(inference, "complete", complete)
    monkeypatch.setattr(inference, "fetch_signature", lambda cid, m: {"text": cid})
    monkeypatch.setattr(inference, "check_signature", lambda *a: None)

    owner.run("bench1", "m", parallel=4)
    # Previously 30 items caused 60+ full rewrites of state.json; with journaling it compacts once at the end!
    assert len(writes) == 1
    assert not owner._journal_path("bench1").exists()
    loaded = owner.load("bench1")
    assert [r["i"] for r in loaded["runs"]["m"]["rows"]] == list(range(30))


def test_journal_crash_recovery_replays_in_flight_rows_and_ignores_torn_tail(tmp_path, monkeypatch):
    _seed_state(tmp_path, monkeypatch, n=6)

    class HardCrash(BaseException):
        pass

    asked = []

    def complete(req, extra=None):
        q = json.loads(req)["messages"][0]["content"]
        i = int(q[1:q.index("?")])
        asked.append(i)
        if i == 3:
            raise HardCrash("simulated SIGKILL mid-call")
        body = json.dumps({"id": f"c{i}", "choices": [{"finish_reason": "stop", "message": {"content": str(i)}}]}).encode()
        return body, json.loads(body)

    monkeypatch.setattr(inference, "complete", complete)
    monkeypatch.setattr(inference, "fetch_signature", lambda cid, m: {"text": cid})
    monkeypatch.setattr(inference, "check_signature", lambda *a: None)

    with pytest.raises(HardCrash):
        owner.run("bench1", "m", parallel=1)

    jp = owner._journal_path("bench1")
    assert jp.exists()
    if os.name != "nt":
        assert stat.S_IMODE(jp.stat().st_mode) == 0o600
    # Append a torn/partial JSON line to simulate power loss mid-write
    with open(jp, "a", encoding="utf-8") as f:
        f.write('{"op":"finish","m":"m","i":99,"trun')

    replayed = owner.load("bench1")["runs"]["m"]
    assert [r["i"] for r in replayed["rows"]] == [0, 1, 2]
    assert replayed["in_flight"] == [{"i": 3, "attempt": 0}]

    # Resuming logs the interrupted item 3 call, asks only items 3..5, and compacts journal away
    asked.clear()
    monkeypatch.setattr(inference, "complete", lambda req, extra=None: (
        (b := json.dumps({"id": f"c{int(json.loads(req)['messages'][0]['content'][1:json.loads(req)['messages'][0]['content'].index('?')])}",
                          "choices": [{"finish_reason": "stop",
                                       "message": {"content": str(int(json.loads(req)["messages"][0]["content"][1:json.loads(req)["messages"][0]["content"].index("?")]))}}]}).encode()),
        json.loads(b),
    ))
    owner.run("bench1", "m", parallel=2)
    final = owner.load("bench1")["runs"]["m"]
    assert [r["i"] for r in final["rows"]] == list(range(6))
    assert any(e["i"] == 3 and "interrupted" in e["error"] for e in final["attempt_log"])
    assert "in_flight" not in final and not jp.exists()


def test_journal_replay_is_idempotent_on_crash_between_state_write_and_unlink(tmp_path, monkeypatch):
    """If the process crashes after atomically replacing state.json and before unlinking journal.jsonl,
    reloading must NOT re-extend attempt_log or duplicate rows (and still replays any later suffix)."""
    _seed_state(tmp_path, monkeypatch, n=4)
    flaky = {1}

    class CrashAfterWrite(BaseException):
        pass

    def complete(req, extra=None):
        q = json.loads(req)["messages"][0]["content"]
        i = int(q[1:q.index("?")])
        if i in flaky:
            flaky.discard(i)
            raise requests.ConnectionError("transient blip")
        body = json.dumps({"id": f"c{i}", "choices": [{"finish_reason": "stop", "message": {"content": str(i)}}]}).encode()
        return body, json.loads(body)

    monkeypatch.setattr(inference, "complete", complete)
    monkeypatch.setattr(inference, "fetch_signature", lambda cid, m: {"text": cid})
    monkeypatch.setattr(inference, "check_signature", lambda *a: None)
    monkeypatch.setattr(owner, "_unlink_journal", lambda jp: (_ for _ in ()).throw(CrashAfterWrite("died before unlink")))

    with pytest.raises(CrashAfterWrite):
        owner.run("bench1", "m", parallel=2)

    jp = owner._journal_path("bench1")
    assert owner._path("bench1").exists() and jp.exists()

    # Repeated loads with the un-unlinked journal still on disk must never duplicate attempt_log or rows!
    for _ in range(3):
        st = owner.load("bench1")
        assert "_journal_applied" not in st
        rn = st["runs"]["m"]
        assert [r["i"] for r in rn["rows"]] == [0, 1, 2, 3]
        assert len(rn["attempt_log"]) == 1 and rn["attempt_log"][0]["i"] == 1
        assert "in_flight" not in rn and "pending" not in rn

    # If a new event is appended to the lingering journal before cleanup, ONLY that new suffix is replayed
    owner._append_journal("bench1", {"op": "finish", "m": "m", "i": 3, "row": None, "log": [{"i": 3, "attempt": 0, "error": "suffix"}]})
    st2 = owner.load("bench1")
    assert len(st2["runs"]["m"]["attempt_log"]) == 2
    assert st2["runs"]["m"]["attempt_log"][-1]["error"] == "suffix"


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
def test_private_files_and_dirs_have_strict_0600_and_0700_permissions(tmp_path, monkeypatch):
    _seed_state(tmp_path, monkeypatch, n=2)
    priv = tmp_path / "private"
    state_p = owner._path("bench1")
    assert stat.S_IMODE(priv.stat().st_mode) == 0o700
    assert stat.S_IMODE(state_p.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(state_p.stat().st_mode) == 0o600

    with owner.lock("bench1"):
        assert stat.S_IMODE((state_p.parent / ".lock").stat().st_mode) == 0o600

    # Keygen files under private/ also get 0600
    monkeypatch.setattr(tee, "execute", lambda *a, **k: ("tx1", "{}", {"pub": "aa" * 32, "sealed": "bb" * 32}))
    monkeypatch.setattr(tee, "fetch_record", lambda tx: {"tx": tx})
    tee.keygen("o.testnet", {"wasm_sha256": "11" * 32})
    tk = priv / f"tee-key-o.testnet-{'11' * 6}.json"
    assert stat.S_IMODE(tk.stat().st_mode) == 0o600

    asker.keygen("o.testnet", {"wasm_sha256": "22" * 32, "project": "p.testnet/asker"})
    ak = priv / f"ask-key-o.testnet-{'22' * 6}-p.testnet_asker.json"
    assert stat.S_IMODE(ak.stat().st_mode) == 0o600


def test_cross_platform_lock_windows_branch(tmp_path, monkeypatch):
    monkeypatch.setattr(owner, "PRIVATE", tmp_path / "private")
    locked = set()

    fake_msvcrt = types.SimpleNamespace(LK_NBLCK=1, LK_UNLCK=2)

    def locking(fd, mode, nbytes):
        if mode == fake_msvcrt.LK_NBLCK:
            if "held" in locked:
                raise OSError("locked")
            locked.add("held")
        elif mode == fake_msvcrt.LK_UNLCK:
            locked.discard("held")

    fake_msvcrt.locking = locking
    monkeypatch.setitem(sys.modules, "msvcrt", fake_msvcrt)
    monkeypatch.setattr(owner.os, "name", "nt")

    h1 = owner.lock("winround")
    with pytest.raises(SystemExit, match="another fuin command is writing round winround"):
        owner.lock("winround")
    h1.close()
    h2 = owner.lock("winround")
    h2.close()


def test_ask_setup_cli_ecies_roundtrip_and_redaction(monkeypatch, capsys):
    priv = X25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    posted = []
    stored_calls = []

    class Resp:
        status_code = 200
        text = ""

        def json(self):
            return {"pubkey": pub_hex}

    monkeypatch.setattr(requests, "post", lambda url, **kw: posted.append((url, kw["json"])) or Resp())
    monkeypatch.setattr(near, "view", lambda *a, **k: "12345000000000000000000")
    monkeypatch.setattr(tee, "_near_file", lambda *a: stored_calls.append(a) or "Transaction ID: tx123")

    # 1. Dry-run defaults to latest pinned asker and stores nothing
    rc = cli.main(["ask-setup", "--owner", "alice.testnet", "--dry-run"])
    assert rc == 0 and stored_calls == []
    assert posted[-1][1]["accessor"]["project_id"] == asker.askers()[-1]["project"]
    assert "dry run: nothing stored" in capsys.readouterr().out

    # 2. Missing NEARAI_API_KEY exits 2 without hitting network
    monkeypatch.delenv("NEARAI_API_KEY", raising=False)
    assert cli.main(["ask-setup", "--owner", "alice.testnet"]) == 2
    assert "NEARAI_API_KEY is not set" in capsys.readouterr().err

    # 3. Live store encrypts with valid ECIES v1 decryptable by keystore private key
    secret_val = "sk-super-secret-value-123456"
    monkeypatch.setenv("NEARAI_API_KEY", secret_val)
    assert cli.main(["ask-setup", "--owner", "alice.testnet"]) == 0
    out_stdout = capsys.readouterr().out
    assert secret_val not in out_stdout and "stored: profile 'nearai'" in out_stdout
    args = json.loads(stored_calls[0][3])
    blob = base64.b64decode(args["encrypted_secrets_base64"])
    assert blob[0] == 1
    eph_pub, nonce, ct = blob[1:33], blob[33:45], blob[45:]
    shared = priv.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"outlayer-keystore-v1").derive(shared)
    plain = json.loads(ChaCha20Poly1305(key).decrypt(nonce, ct, None))
    assert plain == {"NEARAI_API_KEY": secret_val}

    # 4. Failed store redacts secret from stderr
    monkeypatch.setattr(tee, "_near_file", lambda *a: f"Failure: bad call containing {secret_val}")
    assert cli.main(["ask-setup", "--owner", "alice.testnet"]) == 1
    err = capsys.readouterr().err
    assert secret_val not in err and "<redacted>" in err

    # 5. `fuin check --ask` recommends `fuin ask-setup`, not scripts/store_asker_secret.py
    monkeypatch.setattr(near, "view", lambda *a, **k: None)
    msgs = tooling._ask_prerequisites("alice.testnet", [], None)
    assert msgs[0][0] is False and "fuin ask-setup --owner alice.testnet" in msgs[0][1]
    assert "store_asker_secret.py" not in msgs[0][1]
