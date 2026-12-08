"""Enclave-asked rounds (audit mode tee-asked-v1): the owner side.

The asker (ask/, a wasm32-wasip2 build pinned in policy/tee-v2.json `askers`) runs as an OutLayer project whose owner
account holds no keys, so its code and its storage can't be changed or wiped. For each sealed item it records the ask,
makes the one model call itself with the owner's NEAR AI key (an OutLayer secret), checks and scores the signed answer
and records it final; a second ask returns the recorded answer. No question, answer or response body leaves the enclave:
the owner gets each answer's hashes, score and signature, and the aggregate task attests the run's roots and total.
"""

import base64
import hashlib
import json
import math
import os
import sys
import time
from pathlib import Path

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from fuin import core, near, owner, tee
from fuin import policy as P

SECRET_PROFILE, SECRET_VAR = "nearai", "NEARAI_API_KEY"


def ecies_v1(plain: bytes, pub_hex: str) -> bytes:
    """Encrypt plaintext to an OutLayer keystore X25519 pubkey (keystore-worker/src/crypto.rs ECIES v1):
    0x01 || ephemeral X25519 pub (32) || nonce (12) || ChaCha20-Poly1305 ciphertext+tag,
    key = HKDF-SHA256(shared, info="outlayer-keystore-v1")."""
    eph = X25519PrivateKey.generate()
    shared = eph.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"outlayer-keystore-v1").derive(shared)
    nonce = os.urandom(12)
    eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return b"\x01" + eph_pub + nonce + ChaCha20Poly1305(key).encrypt(nonce, plain, None)


def setup_secret(owner_id: str, project: str | None = None, *, dry_run: bool = False, api_key: str | None = None) -> int:
    """Encrypt the owner's NEAR AI key locally to OutLayer's keystore pubkey and store it for an asker project,
    readable only when `owner_id` calls that locked project (Whitelist [owner_id]). Prints nothing secret."""
    if not project:
        pinned = askers()
        if not pinned:
            print("policy/tee-v2.json pins no asker build", file=sys.stderr)
            return 1
        project = pinned[-1]["project"]
    value = "x" * 64 if dry_run else (api_key if api_key is not None else os.environ.get(SECRET_VAR, ""))
    if not value:
        print(f"{SECRET_VAR} is not set: put it in .env and run with --env-file .env", file=sys.stderr)
        return 2
    tp = tee.tee_policy()
    api, contract = tp["outlayer"]["api"], tp["outlayer"]["contract"]
    # the coordinator builds the keystore seed "project:<project>:<owner>" from these fields; only the variable NAME is sent
    r = requests.post(f"{api}/secrets/pubkey", json={"accessor": {"type": "Project", "project_id": project}, "owner": owner_id,
                                                     "profile": SECRET_PROFILE, "secrets_json": json.dumps({SECRET_VAR: ""})}, timeout=60)
    if r.status_code != 200:
        print(f"keystore pubkey request failed: HTTP {r.status_code} {r.text[:300]}", file=sys.stderr)
        return 1
    pub = r.json()["pubkey"]
    if len(bytes.fromhex(pub)) != 32:
        print("unexpected keystore pubkey length", file=sys.stderr)
        return 1
    payload = json.dumps({SECRET_VAR: value}).encode()
    blob = ecies_v1(payload, pub)
    assert blob[0] == 1 and len(blob) == 1 + 32 + 12 + len(payload) + 16
    args = {"accessor": {"Project": {"project_id": project}}, "profile": SECRET_PROFILE,
            "encrypted_secrets_base64": base64.b64encode(blob).decode(), "access": {"Whitelist": {"accounts": [owner_id]}},
            "vault_id": None}
    cost = int(near.view(contract, "estimate_storage_cost", {**args, "owner": owner_id}))
    deposit = f"{math.ceil(cost / 1e18) / 1e6:.6f} NEAR"  # rounded up to the micro-NEAR
    print(f"keystore pubkey {pub[:12]}…; secret encrypted on this machine ({len(blob)} bytes); storage deposit {deposit}")
    if dry_run:
        print("dry run: nothing stored")
        return 0
    out = tee._near_file(owner_id, contract, "store_secrets", json.dumps(args).encode(), "100 Tgas", deposit)
    ok = "Transaction ID" in out and "Failure" not in out and "panicked" not in out
    print(("stored" if ok else "NOT stored") + f": profile '{SECRET_PROFILE}' for {project}, readable only in runs called by {owner_id}")
    if not ok:
        print(out[-400:].replace(value, "<redacted>"), file=sys.stderr)
    return 0 if ok else 1


def askers() -> list[dict]:
    return tee.tee_policy().get("askers", [])


def asker_for(policy: dict) -> dict:
    a = policy["audit"]
    found = [x for x in askers() if x["wasm_sha256"] == a["asker_wasm_sha256"] and x["project"] == a["asker_project"]]
    if not found:
        raise SystemExit(f"the round sealed asker {a['asker_wasm_sha256'][:12]}… in {a['asker_project']}, which policy/tee-v2.json doesn't list")
    return found[0]


def secrets_ref(st: dict) -> dict:
    return {"profile": "nearai", "account_id": st["owner"]}


def keygen(owner_id: str, ak: dict) -> dict:
    """The asker's in-enclave key for this owner (sealed under the project's key: only the locked project's code opens it)."""
    # one per (owner, build, project): the secret is sealed under the project's key, so another project can't open it
    path = owner.PRIVATE / f"ask-key-{owner_id}-{ak['wasm_sha256'][:12]}-{ak['project'].replace('/', '_')}.json"
    if path.exists():
        return json.loads(path.read_text())
    tx, input_data, out = tee.execute(owner_id, {"mode": "keygen"}, ak, project=ak["project"])
    if "pub" not in out:
        raise RuntimeError(f"asker keygen failed: {out}")
    key = {"owner": owner_id, "wasm_sha256": ak["wasm_sha256"], "project": ak["project"], "pub": out["pub"], "sealed": out["sealed"],
           "transaction_hash": tx}
    owner.write_private(path, json.dumps(key, indent=1))
    return key


def plaintext(st: dict, model: str, rn: dict) -> dict:
    """The sealed round as the asker reads it: tee.plaintext's fields without rows (the enclave makes them)."""
    return {"v": "fuin-tee-round-v1", "model": model, "policy_jcs": core.jcs(st["policy"]).decode(),
            **({"seal_block_hash": st["seal"]["block_hash"]} if P.is_seal_bound(st["policy"]) else {}),
            **({"model_pub": tee._signer_pub(rn).hex()} if P.is_e2ee(st["policy"]) else {}),
            "items": [{"salt": r["salt"], "item_jcs": core.jcs(r["item"]).decode()} for r in st["items"]]}


def _check_item(out: dict, st: dict, model: str, i: int, signer: str) -> dict:
    """An ask's output, checked before it is kept: this round, this item, this signer, a valid provider_tee signature."""
    from eth_account import Account
    from eth_account.messages import encode_defunct
    if out.get("v") != "fuin-ask-item-v1" or (out.get("model"), out.get("i"), out.get("benchmark_root")) != (model, i, st["seal"]["root"]):
        raise RuntimeError(f"item {i}: unexpected asker output {str(out)[:200]}")
    text = f"{model}:{out['req_sha256']}:{out['resp_sha256']}"
    who = Account.recover_message(encode_defunct(text=text), signature=out["signature"]).lower()
    if who != signer or str(out["signing_address"]).lower() != signer or out["score"] not in (0, 1):
        raise RuntimeError(f"item {i}: signature doesn't recover to the preflighted signer")
    return {"i": i, "req_sha256": out["req_sha256"], "resp_sha256": out["resp_sha256"], "score": out["score"],
            "unreadable": bool(out.get("unreadable")), "attempts": out.get("attempts"),
            "signature": {"text": text, "signature": out["signature"], "signing_address": out["signing_address"],
                          "signature_kind": "provider_tee", "signing_algo": "ecdsa"}}


def run(bid: str, model: str, host, tries: int = 3, max_spend: float | None = None) -> dict:
    """Ask every item of this model's run inside the enclave, then have the enclave attest the run (aggregate)."""
    st = owner.load(bid)
    if not P.is_asked_round(st["policy"]):
        raise SystemExit("not an enclave-asked round (seal it with --ask)")
    if "seal" not in st:
        raise SystemExit("round not sealed yet")
    ak = asker_for(st["policy"])
    rn = owner.preflight(st, model)
    if "commit" in rn:
        raise SystemExit(f"{model} run already committed")
    from fuin import cost
    budget, pr = cost.budget(st, max_spend)  # --max-spend: the owner never sees an ask's usage, so each ask counts at its bound
    cap = st["policy"]["models"][model]["max_tokens"]

    def within_limit(i: int) -> None:
        worst = cost.bound(st["items"][i]["item"]["question"], cap, pr[model])
        if budget and not budget.reserve(worst):
            raise SystemExit(budget.stop(f"item {i}'s ask"))
        if budget:
            budget.settle(worst)  # its usage stays inside the enclave, so an ask always counts at its bound

    key = keygen(st["owner"], ak)
    blob, eph_pub, nonce = tee.encrypt(tee.jdump(plaintext(st, model, rn)).encode(), key["pub"])
    url, encoding, cleanup = host(blob)  # one hosted ciphertext for every ask and the aggregate; deleted at the end
    try:
        served = requests.get(url, timeout=120).content
        base = {"url": url, "blob_sha256": hashlib.sha256(served).hexdigest(), "encoding": encoding, "sealed": key["sealed"],
                "eph_pub": eph_pub, "nonce": nonce}
        done = {r["i"] for r in rn["rows"]}
        for i in range(len(st["items"])):
            if i in done:
                continue
            row = ask_item(st, model, i, lambda i=i: (within_limit(i), tee.request(st["owner"], {"mode": "ask", **base, "i": i, "signer": rn["signer"]}, ak,
                                                                                   project=ak["project"], secrets_ref=secrets_ref(st))[0])[1], tries)
            print(f"  {i}: score {row['score']} (attempt {row['attempts']})", flush=True)
        tx, input_data, out = tee.execute(st["owner"], {"mode": "aggregate", **base}, ak, project=ak["project"])
    finally:
        if cleanup:
            cleanup()
    want = expected(st, model, rn)
    diff = {k: (out.get(k), v) for k, v in want.items() if out.get(k) != v}
    if out.get("v") != "fuin-tee-asked-v1" or diff:
        raise RuntimeError(f"asker aggregate differs from the asked rows: {out.get('error') or diff}")
    rn["tee_asked"] = {"v": "fuin-tee-asked-evidence-v1", "transaction_hash": tx, "input_data": input_data, "output": out,
                       "record": tee.fetch_record(tx), "scorer_url": ak["url"]}
    owner.save(st)
    rn["tee_asked_check"] = check(st, model, host)
    owner.save(st)
    return st


# OutLayer keeps running an ask up to its 180 s cap after NEAR's ~125 s yield window reports failure, and writes its final
# record then; a retry sent sooner finds the item still pending and makes a second model call
# (evidence/2026-12-07-outlayer-spike/, round 8 item 37). Waiting past the cap lets the retry read that record instead.
ASK_RETRY_AFTER_S = 185


def ask_item(st: dict, model: str, i: int, sign_ask, tries: int = 3) -> dict:
    """Ask one item and record its row. The signed ask is saved before it is sent, so a rerun after an interruption waits
    for that same ask instead of sending another: a second ask of an item still in flight would be a second model call."""
    rn = st["runs"][model]
    for attempt in range(tries):  # a pending ask (nothing left the enclave) may be retried; the enclave counts it
        try:
            p = rn.get("pending_ask")
            if not p or p["i"] != i:
                p = rn["pending_ask"] = {"i": i, **sign_ask(), "sent_at": time.time()}
                owner.save(st)  # on disk before the enclave sees it
            else:
                print(f"  {i}: waiting for the ask sent earlier ({p['tx']})", flush=True)
            out = tee.outcome(p, st["owner"])
            if "error" in out:
                raise RuntimeError(out["error"])
            row = {**_check_item(out, st, model, i, rn["signer"]), "ask_tx": p["tx"]}
            break
        except near.RpcError as e:  # the network, not the ask: keep the pending ask, so the rerun waits for it
            raise SystemExit(f"item {i}: couldn't reach the chain ({str(e)[:120]}); rerun `fuin ask`: the ask in flight is kept")
        except RuntimeError as e:
            sent_at = (rn.pop("pending_ask", None) or {}).get("sent_at")
            rn["attempt_log"].append({"i": i, "attempt": attempt, "error": str(e)[:200]})
            owner.save(st)
            print(f"  {i}: attempt {attempt + 1} failed: {str(e)[:120]}", flush=True)
            wait = (sent_at + ASK_RETRY_AFTER_S - time.time()) if sent_at else 0
            if attempt + 1 < tries and wait > 0:
                print(f"  {i}: waiting {wait:.0f} s before retrying, so an ask the enclave may still be running finishes first", flush=True)
                time.sleep(wait)
    else:
        raise SystemExit(f"item {i}: {tries} asks failed; rerun `fuin ask` to resume (a recorded answer is never re-asked)")
    rn["rows"].append(row)
    rn.pop("pending_ask", None)
    owner.save(st)
    return row


def check(st: dict, model: str, host) -> dict:
    """Have the scorer rebuild every request of the asked run with the true seal block hash (mode asked-check): each must
    equal the request the model signed, so every recorded ask came after the seal, and the roots must equal the run's."""
    rn = st["runs"][model]
    tp = tee.tee_policy()
    sc = next(x for x in reversed(tp["scorers"]) if x["wasm_sha256"] in tp.get("asked_checkers", []))
    rows = sorted(rn["rows"], key=lambda r: r["i"])
    plain = {**plaintext(st, model, rn), "signer": rn["signer"],
             "asked": [{"req_sha256": r["req_sha256"], "resp_sha256": r["resp_sha256"], "score": r["score"]} for r in rows]}
    tx, input_data, out = tee._sealed_task(st["owner"], host, sc, "asked-check", plain)
    want = {k: v for k, v in expected(st, model, rn).items() if k not in ("retried", "unreadable")}
    diff = {k: (out.get(k), v) for k, v in want.items() if out.get(k) != v}
    if out.get("v") != "fuin-tee-asked-check-v1" or diff:
        raise RuntimeError(f"asked-check differs from the asked run: {out.get('error') or diff}")
    return {"v": "fuin-tee-asked-check-evidence-v1", "transaction_hash": tx, "input_data": input_data, "output": out,
            "record": tee.fetch_record(tx), "scorer_url": sc["url"]}


def expected(st: dict, model: str, rn: dict) -> dict:
    """What a faithful aggregate must output, from the asked rows (the commit uses the same rows)."""
    rows = sorted(rn["rows"], key=lambda r: r["i"])
    bl = owner.benchmark_leaves(st)
    rl = [core.run_leaf(r["i"], bl[r["i"]], bytes.fromhex(r["req_sha256"]), bytes.fromhex(r["resp_sha256"]), r["score"]) for r in rows]
    out = {"model": model, "n": len(st["items"]), "total": sum(r["score"] for r in rows), "benchmark_root": st["seal"]["root"],
           "policy_hash": P.policy_hash(st["policy"]), "run_root": core.merkle_root(rl).hex(), "signer": rn["signer"],
           "retried": sum(max(0, (r.get("attempts") or 1) - 1) for r in rows)}
    if P.is_seal_bound(st["policy"]):
        out["seal_block_hash"] = st["seal"]["block_hash"]
    if P.is_e2ee(st["policy"]):
        out["unreadable"] = sum(1 for r in rows if r.get("unreadable"))
    return out
