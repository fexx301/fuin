"""Model attestation report checks (spec: Attestation acceptance policy).

Credential-free: needs network access to Intel PCS (quote collateral) and NVIDIA NRAS (GPU verdict).
"""

import asyncio
import base64
from datetime import UTC, datetime
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import struct
import threading
import time

import dcap_qvl
import requests

from fuin import POLICY, _http

NRAS_URL = "https://nras.attestation.nvidia.com/v3/attest/gpu"
NRAS_JWKS_POLICY = POLICY / "nras-jwks.json"
CATALOG_URL = "https://cloud-api.near.ai/v1/model/list"
IMAGE_RE = re.compile(r"image:\s*\S*?([a-z0-9][\w./-]*@sha256:[0-9a-f]{64})")


def _json(v):
    return json.loads(v) if isinstance(v, str) else v


def app_compose(report: dict) -> str:
    return _json(report["info"])["tcb_info"]["app_compose"]


def compose_hash(report: dict) -> str:
    return hashlib.sha256(app_compose(report).encode()).hexdigest()


def image_digests(report: dict) -> list[str]:
    compose = _json(app_compose(report))
    return sorted(set(IMAGE_RE.findall(compose.get("docker_compose_file", ""))))


def replay_rtmr3(event_log) -> bytes:
    rtmr = bytes(48)
    for ev in _json(event_log):
        if ev.get("imr") != 3:
            continue
        digest = hashlib.sha384(
            struct.pack("<I", ev["event_type"]) + b":" + ev["event"].encode() + b":" + bytes.fromhex(ev["event_payload"])
        ).digest()
        if ev.get("digest") and bytes.fromhex(ev["digest"]) != digest:
            raise ValueError("event log digest mismatch")
        rtmr = hashlib.sha384(rtmr + digest).digest()
    return rtmr


def parse_report_data(report_data: bytes) -> tuple[bytes, bytes]:
    """64 bytes: signer (20-byte address, zero-padded to 32) || 32-byte client nonce."""
    if len(report_data) != 64:
        raise ValueError("report data must be 64 bytes")
    return report_data[:32], report_data[32:]


_COLLATERAL_TTL_S = 3600  # keep in-process / disk collateral fresh (also bounded by Intel's nextUpdate)
_COLLATERAL_MEM: dict[tuple[str, str, str], tuple[float, object]] = {}
_COLLATERAL_GUARD = threading.Lock()
_COLLATERAL_LOCKS: dict[tuple[str, str, str], threading.Lock] = {}


def _key_lock(ckey: tuple[str, str, str]) -> threading.Lock:
    with _COLLATERAL_GUARD:
        lk = _COLLATERAL_LOCKS.get(ckey)
        if lk is None:
            lk = _COLLATERAL_LOCKS[ckey] = threading.Lock()
        return lk


def _collateral_fresh(pcs_dict: dict, fetched_at: float, now: float) -> bool:
    if now - fetched_at >= _COLLATERAL_TTL_S:
        return False
    try:
        nxt = json.loads(pcs_dict["tcb_info"]).get("nextUpdate")
        if nxt:
            exp = datetime.fromisoformat(nxt.replace("Z", "+00:00")).timestamp()
            if now >= exp - 60:
                return False
    except (KeyError, ValueError, TypeError):
        pass
    return True


def _collateral_disk_path(ckey: tuple[str, str, str]) -> Path | None:
    d = os.environ.get("FUIN_CACHE_DIR")
    if not d:
        return None
    safe = "-".join(re.sub(r"[^A-Za-z0-9._-]", "_", part) for part in ckey)
    return Path(d) / "tdx" / f"{safe}.json"


async def _collateral(quote: bytes):
    r = dcap_qvl.get_collateral(dcap_qvl.INTEL_PCS_URL, quote)
    return await r if inspect.isawaitable(r) else r


_ORIG_COLLATERAL = _collateral


def _pcs_reachable() -> bool:
    try:
        _http.get(f"{dcap_qvl.INTEL_PCS_URL.rstrip('/')}/tdx/certification/v4/qe/identity", timeout=15)
        return True
    except requests.RequestException:
        return False


def _materialize_collateral(pcs_dict: dict, cert_chain_pem: str):
    """Combine Intel PCS collateral (shared per FMSPC) with this quote's own PCK certificate chain."""
    return dcap_qvl.QuoteCollateralV3.from_json(json.dumps({**pcs_dict, "pck_certificate_chain": cert_chain_pem}))


def _get_collateral_cached(raw: bytes, ckey: tuple[str, str, str], cert_chain_pem: str):
    now = time.time()
    use_cache = _collateral is _ORIG_COLLATERAL and bool(cert_chain_pem)
    if use_cache:
        with _COLLATERAL_GUARD:
            hit = _COLLATERAL_MEM.get(ckey)
        if hit is not None and _collateral_fresh(hit[1], hit[0], now):
            return _materialize_collateral(hit[1], cert_chain_pem)
    with _key_lock(ckey):
        now = time.time()
        if use_cache:
            with _COLLATERAL_GUARD:
                hit = _COLLATERAL_MEM.get(ckey)
            if hit is not None and _collateral_fresh(hit[1], hit[0], now):
                return _materialize_collateral(hit[1], cert_chain_pem)
            dp = _collateral_disk_path(ckey)
            if dp is not None and dp.exists():
                try:
                    mtime = dp.stat().st_mtime
                    if now - mtime < _COLLATERAL_TTL_S:
                        pcs_dict = json.loads(dp.read_text(encoding="utf-8"))
                        if isinstance(pcs_dict, dict) and _collateral_fresh(pcs_dict, mtime, now):
                            coll = _materialize_collateral(pcs_dict, cert_chain_pem)
                            with _COLLATERAL_GUARD:
                                _COLLATERAL_MEM[ckey] = (mtime, pcs_dict)
                            return coll
                except (OSError, ValueError, TypeError):
                    pass
        for attempt in (1, 2):  # one retry: a single dropped request to Intel would otherwise read as an outage (the pilot hit one)
            try:
                collateral = asyncio.run(_collateral(raw))
                break
            except ValueError as e:  # an outage only if the request failed or Intel doesn't answer; otherwise the quote is at fault
                dropped = any(m in str(e) for m in ("error sending request", "timed out", "dns error"))
                if dropped and attempt == 1:
                    time.sleep(3)
                    continue
                if dropped or not _pcs_reachable():
                    raise RuntimeError(f"Intel collateral unavailable: {str(e)[:160]}") from e
                raise ValueError(f"quote rejected at the collateral step: {str(e)[:160]}") from e
        if use_cache and hasattr(collateral, "to_json"):
            try:
                pcs_dict = json.loads(collateral.to_json())
                pcs_dict.pop("pck_certificate_chain", None)  # quote-specific; never shared across quotes
                fetched = time.time()
                with _COLLATERAL_GUARD:
                    _COLLATERAL_MEM[ckey] = (fetched, pcs_dict)
                dp = _collateral_disk_path(ckey)
                if dp is not None:
                    dp.parent.mkdir(parents=True, exist_ok=True)
                    tmp = dp.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
                    tmp.write_text(json.dumps(pcs_dict), encoding="utf-8")
                    tmp.replace(dp)
            except (OSError, ValueError, TypeError):
                pass
        return collateral


def quote_key(quote_hex: str) -> tuple[str, bytes, str]:
    """Parse a TDX/SGX quote and return (f'{type}:{fmspc}:{ca}', raw_bytes, pck_cert_chain_pem)."""
    raw = bytes.fromhex(quote_hex)
    q = dcap_qvl.parse_quote(raw)
    key_str = f"{q.quote_type()}:{q.fmspc().upper()}:{q.ca().lower()}"
    try:
        cert_chain_pem = q.cert_chain_pem_bytes().decode("utf-8")
    except (ValueError, AttributeError):
        cert_chain_pem = ""
    return key_str, raw, cert_chain_pem


def fetch_collateral_pcs(raw: bytes, key_str: str, cert_chain_pem: str) -> tuple[dict, int]:
    """Fetch Intel PCS collateral (without quote-specific PCK chain) and its fetch timestamp."""
    parts = key_str.split(":")
    ckey = (parts[0], parts[1], parts[2])
    coll = _get_collateral_cached(raw, ckey, cert_chain_pem)
    with _COLLATERAL_GUARD:
        hit = _COLLATERAL_MEM.get(ckey)
    if hit is not None:
        return json.loads(json.dumps(hit[1])), int(hit[0])
    pcs_dict = json.loads(coll.to_json())
    pcs_dict.pop("pck_certificate_chain", None)
    return pcs_dict, int(time.time())


def verify_quote_archival(quote_hex: str, tdx_collaterals: dict):
    """Verify a TDX quote at the archival collateral's fetched_at timestamp against Intel's pinned root CA.

    Raises RuntimeError if no collateral for this quote's (type, fmspc, ca) is present, and ValueError/TypeError if the
    quote or collateral is invalid, tampered, or fetched_at lies outside Intel's signed validity window.
    """
    key_str, raw, cert_chain_pem = quote_key(quote_hex)
    entry = (tdx_collaterals or {}).get(key_str)
    if entry is None:
        raise RuntimeError(f"archival Intel TDX collateral missing for {key_str}")
    if not cert_chain_pem:
        raise ValueError("quote carries no PCK certificate chain")
    coll = _materialize_collateral(entry["collateral"], cert_chain_pem)
    fetched_at = int(entry["fetched_at"])
    res = dcap_qvl.verify(raw, coll, fetched_at)
    rep = json.loads(res.to_json())["report"]
    td = rep.get("TD10") or rep.get("TD15")
    if td is None:
        raise ValueError("not a TDX quote")
    return res.status, list(res.advisory_ids), td, fetched_at


def verify_quote(quote_hex: str, *, archival: dict | None = None, archival_only: bool = False, used=None):
    """Returns (status, advisory_ids, td_report dict).

    Raises ValueError/TypeError for a malformed or invalid quote, and RuntimeError when Intel's collateral can't be
    fetched for a well-formed quote: an outage, not evidence of tampering. (The combined dcap call raised ValueError
    for both, so an Intel outage was refused as an invalid quote.)
    """
    if archival_only:
        status, adv, td, ts = verify_quote_archival(quote_hex, (archival or {}).get("tdx_collaterals") or {})
        if used is not None:
            used.record("tdx", ts)
        return status, adv, td
    key_str, raw, cert_chain_pem = quote_key(quote_hex)
    parts = key_str.split(":")
    ckey = (parts[0], parts[1], parts[2])
    try:
        collateral = _get_collateral_cached(raw, ckey, cert_chain_pem)
    except RuntimeError:
        if archival and key_str in (archival.get("tdx_collaterals") or {}):
            status, adv, td, ts = verify_quote_archival(quote_hex, archival["tdx_collaterals"])
            if used is not None:
                used.record("tdx", ts)
            return status, adv, td
        raise
    res = dcap_qvl.verify(raw, collateral, int(time.time()))
    rep = json.loads(res.to_json())["report"]
    td = rep.get("TD10") or rep.get("TD15")
    if td is None:
        raise ValueError("not a TDX quote")
    return res.status, list(res.advisory_ids), td


_ORIG_VERIFY_QUOTE = verify_quote


NRAS_ISSUER = "https://nras.attestation.nvidia.com"
NRAS_JWKS = "https://nras.attestation.nvidia.com/.well-known/jwks.json"
_NRAS_KEYS: dict = {}  # NVIDIA's signing keys by kid, fetched once per process
_NRAS_RAW_JWKS: dict[str, dict] = {}
_NRAS_LOCK = threading.Lock()


def _b64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def pinned_nras_jwks() -> dict:
    """The verifier's pinned, append-only, human-reviewed NVIDIA NRAS signing keys (policy/nras-jwks.json)."""
    if not NRAS_JWKS_POLICY.exists():
        return {"keys": []}
    return json.loads(NRAS_JWKS_POLICY.read_text(encoding="utf-8"))


def _ec_pub_from_jwk(k: dict):
    from cryptography.hazmat.primitives.asymmetric import ec
    if not isinstance(k, dict) or k.get("kty") != "EC" or k.get("crv") != "P-384":
        return None
    if not isinstance(k.get("x"), str) or not isinstance(k.get("y"), str):
        return None
    try:
        return ec.EllipticCurvePublicNumbers(
            int.from_bytes(_b64u(k["x"]), "big"), int.from_bytes(_b64u(k["y"]), "big"), ec.SECP384R1()).public_key()
    except (ValueError, TypeError):
        return None


def _nras_key(kid: str, *, pinned_only: bool = False, jwks_policy: dict | None = None):
    """NVIDIA's ES384 (P-384) public key for this kid.

    In archival mode (`pinned_only=True`), keys come ONLY from the verifier's pinned policy/nras-jwks.json
    (never from a certificate and never from the network). Live mode checks pinned keys first, then NVIDIA's live JWKS.
    """
    if not kid:
        return None
    if pinned_only:
        pol = jwks_policy if jwks_policy is not None else pinned_nras_jwks()
        for k in pol.get("keys", []):
            if k.get("kid") == kid:
                return _ec_pub_from_jwk(k)
        return None
    with _NRAS_LOCK:
        if kid in _NRAS_KEYS:
            return _NRAS_KEYS[kid]
    # Check pinned policy before going to the network (when live requests.get isn't monkeypatched in a test)
    if requests.get is _http._ORIG_GET:
        pol = jwks_policy if jwks_policy is not None else pinned_nras_jwks()
        for k in pol.get("keys", []):
            if k.get("kid") == kid:
                pub = _ec_pub_from_jwk(k)
                if pub is not None:
                    with _NRAS_LOCK:
                        _NRAS_KEYS[kid] = pub
                        _NRAS_RAW_JWKS[kid] = k
                    return pub
    r = _http.get(NRAS_JWKS, timeout=30)
    r.raise_for_status()
    loaded, raw_loaded = {}, {}
    for k in r.json().get("keys", []):
        pub = _ec_pub_from_jwk(k)
        if pub is not None and isinstance(k.get("kid"), str):
            loaded[k["kid"]] = pub
            raw_loaded[k["kid"]] = k
    with _NRAS_LOCK:
        _NRAS_KEYS.update(loaded)
        _NRAS_RAW_JWKS.update(raw_loaded)
        return _NRAS_KEYS.get(kid)


def nras_token_ok(jwt: str, nonce: str, now: float | None = None, *, pinned_only: bool = False, jwks_policy: dict | None = None) -> bool:
    """NVIDIA's verdict token: ES384-signed by a key in NVIDIA's key set, issued by NRAS, inside its validity window,
    bound to this report's nonce (eat_nonce), with an explicit overall pass (review 5)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    try:
        h64, c64, s64 = jwt.split(".")
        header, claims, sig = json.loads(_b64u(h64)), json.loads(_b64u(c64)), _b64u(s64)
    except ValueError:
        return False
    key = _nras_key(header.get("kid", ""), pinned_only=pinned_only, jwks_policy=jwks_policy) if header.get("alg") == "ES384" else None
    if key is None or len(sig) != 96:
        return False
    try:
        key.verify(utils.encode_dss_signature(int.from_bytes(sig[:48], "big"), int.from_bytes(sig[48:], "big")),
                   f"{h64}.{c64}".encode(), ec.ECDSA(hashes.SHA384()))
    except InvalidSignature:
        return False
    now = time.time() if now is None else now
    nbf, exp = claims.get("nbf"), claims.get("exp")
    if not isinstance(nbf, (int, float)) or not isinstance(exp, (int, float)):
        return False
    return (claims.get("iss") == NRAS_ISSUER and nbf <= now + 300 and exp >= now - 300
            and str(claims.get("eat_nonce", "")).lower() == nonce.lower() and claims.get("x-nvidia-overall-att-result") is True)


def nras_unpinned_kid(jwt: str, jwks_policy: dict | None = None) -> str | None:
    """The token's kid if it is a well-formed ES384 token whose kid policy/nras-jwks.json doesn't pin, else None.
    NVIDIA rotates keys many times a day: a genuine archive signed with a key not yet pinned is unapproved, not forged."""
    try:
        header = json.loads(_b64u(jwt.split(".")[0]))
    except (ValueError, IndexError, AttributeError):
        return None
    kid = header.get("kid") if isinstance(header, dict) and header.get("alg") == "ES384" else None
    if not isinstance(kid, str) or not kid:
        return None
    pol = jwks_policy if jwks_policy is not None else pinned_nras_jwks()
    return None if any(k.get("kid") == kid for k in pol.get("keys", [])) else kid


def nras_fetch_token(nvidia_payload, nonce: str | None = None) -> tuple[str, int, dict | None]:
    """POST GPU evidence to NVIDIA NRAS, verify the EAT JWT live, and return (jwt, fetched_at, jwk_used)."""
    body = nvidia_payload if isinstance(nvidia_payload, str) else json.dumps(nvidia_payload)
    r = _http.post(NRAS_URL, data=body, headers={"Content-Type": "application/json"}, timeout=60)
    r.raise_for_status()
    tok = r.json()[0][1]
    fetched_at = int(time.time())
    want_nonce = nonce if nonce is not None else str(_json(nvidia_payload).get("nonce", ""))
    if not nras_token_ok(tok, want_nonce, now=float(fetched_at)):
        raise ValueError("NVIDIA NRAS verdict token failed verification")
    kid = json.loads(_b64u(tok.split(".")[0])).get("kid", "")
    with _NRAS_LOCK:
        jwk = _NRAS_RAW_JWKS.get(kid)
    return tok, fetched_at, jwk


def nras_verdict(nvidia_payload, nonce: str | None = None) -> bool:
    """POST the GPU evidence unchanged to NVIDIA NRAS; True only on a verified overall pass for this nonce (the
    evidence's own nonce unless given)."""
    body = nvidia_payload if isinstance(nvidia_payload, str) else json.dumps(nvidia_payload)
    r = _http.post(NRAS_URL, data=body, headers={"Content-Type": "application/json"}, timeout=60)
    r.raise_for_status()
    return nras_token_ok(r.json()[0][1], nonce if nonce is not None else str(_json(nvidia_payload).get("nonce", "")))


def tcb_outcome(status: str, advisories: list[str]) -> str:
    """The TCB rule from the Oct 24 design (README, "When it was written"): clean / warning / revoked."""
    if status == "Revoked":
        return "revoked"
    return "clean" if status == "UpToDate" and not advisories else "warning"


def check_report(report: dict, nonce_hex: str, policy: dict, *, use_nras: bool = True,
                 archival: dict | None = None, archival_only: bool = False,
                 nras_jwks: dict | None = None, used=None) -> dict:
    """Check one model report under an attestation policy. Returns per-check results and an outcome.

    outcome: "accepted", "accepted_with_warning", ("refused", code) or ("cant_certify", code).
    """
    if not all(isinstance(report.get(k), str) for k in ("model_name", "signing_address", "intel_quote")):
        # NEAR also serves models from partners' own TEEs (Chutes, Tinfoil) with their own evidence format; Fūin checks only NEAR's
        return {"model": report.get("model_name") or report.get("model"), "signing_address": str(report.get("signing_address", "")).lower(),
                "error": f"attested by {report.get('provider') or 'another scheme'}, in a format Fūin doesn't verify",
                "outcome": ("cant_certify", "policy_unsupported")}
    checks: dict = {"model": report["model_name"], "signing_address": report["signing_address"].lower()}
    nonce = nonce_hex.lower()
    try:
        if verify_quote is _ORIG_VERIFY_QUOTE:
            status, advisories, td = verify_quote(report["intel_quote"], archival=archival, archival_only=archival_only, used=used)
        else:
            status, advisories, td = verify_quote(report["intel_quote"])
    except (ValueError, KeyError, TypeError) as e:
        return {**checks, "error": str(e), "outcome": ("refused", "attestation_invalid")}
    except RuntimeError as e:  # collateral service unreachable
        return {**checks, "error": str(e), "outcome": ("cant_certify", "evidence_unavailable")}
    signer_rd, nonce_rd = parse_report_data(bytes.fromhex(td["report_data"]))
    signer = bytes.fromhex(report["signing_address"].removeprefix("0x"))
    checks.update(
        quote_status=status,
        advisories=advisories,
        signing_algo_ok=report.get("signing_algo") == "ecdsa",
        report_data_signer_ok=signer_rd == signer.ljust(32, b"\0"),
        report_data_nonce_ok=nonce_rd.hex() == nonce,
        request_nonce_ok=str(report.get("request_nonce", "")).lower() == nonce,
        debug_off=int(td["td_attributes"][:2], 16) & 1 == 0,
        mrconfigid_ok=bytes.fromhex(td["mr_config_id"]) == b"\x01" + bytes.fromhex(compose_hash(report)) + bytes(15),
        gpu_nonce_ok=str(_json(report["nvidia_payload"]).get("nonce", "")).lower() == nonce,
    )
    try:
        checks["rtmr3_ok"] = replay_rtmr3(report["event_log"]).hex() == td["rt_mr3"]
    except ValueError:
        checks["rtmr3_ok"] = False
    bad = [k for k, v in checks.items() if k.endswith(("_ok", "_off")) and v is not True]
    if bad:
        return {**checks, "failed": bad, "outcome": ("refused", "attestation_invalid")}
    tcb = tcb_outcome(status, advisories)
    if tcb == "revoked":
        return {**checks, "outcome": ("refused", "tcb_revoked")}
    accepted = policy.get("models", {}).get(report["model_name"], {}).get("compose_hashes", {})
    checks["compose_hash"] = compose_hash(report)
    if checks["compose_hash"] not in accepted:
        return {**checks, "outcome": ("cant_certify", "measurement_unapproved")}
    # the OS the application runs on (firmware, kernel, initrd, cmdline) must be an approved measurement too; MRCONFIGID and
    # RTMR3 only identify the application, and an unapproved OS could fake those extends
    entry = accepted[checks["compose_hash"]]
    os_seen = {k: td[k] for k in ("mr_td", "rt_mr0", "rt_mr1", "rt_mr2")}
    checks["os_approved"] = (os_seen in entry.get("os_measurements", [])
                             and (report.get("info") or {}).get("os_image_hash") == entry.get("os_image_hash"))
    if not checks["os_approved"]:
        return {**checks, "os_seen": os_seen, "outcome": ("cant_certify", "measurement_unapproved")}
    if use_nras:
        def _check_nras_archival():
            nr = (archival or {}).get("nras")
            if not isinstance(nr, dict):
                return "unavailable", "archival NVIDIA NRAS verdict missing"
            if "jwks" in nr or "keys" in nr:
                return "refused", "certificate must not supply NVIDIA signing keys"
            kid = nras_unpinned_kid(nr["token"], nras_jwks)
            if kid:
                return "unpinned", f"archival NVIDIA token signed by key {kid}, which policy/nras-jwks.json does not pin yet"
            ok = nras_token_ok(nr["token"], nonce, now=float(nr["fetched_at"]), pinned_only=True, jwks_policy=nras_jwks)
            if not ok:
                return "refused", "archival NVIDIA NRAS token failed verification"
            if used is not None:
                used.record("nras", int(nr["fetched_at"]))
            return "ok", True

        if archival_only:
            st_nras, val = _check_nras_archival()
            if st_nras == "unavailable":
                return {**checks, "error": f"NRAS: {val}", "outcome": ("cant_certify", "evidence_unavailable")}
            if st_nras == "refused":
                return {**checks, "nras_ok": False, "error": f"NRAS: {val}", "outcome": ("refused", "attestation_invalid")}
            if st_nras == "unpinned":
                return {**checks, "error": f"NRAS: {val}", "outcome": ("cant_certify", "nras_key_unapproved")}
            checks["nras_ok"] = True
        else:
            try:
                checks["nras_ok"] = nras_verdict(report["nvidia_payload"], nonce)
            except (requests.RequestException, ValueError, KeyError, IndexError) as e:
                # NRAS answering 4xx (not 429) looked at the evidence and rejected it: only --archival may judge it at capture time
                resp = getattr(e, "response", None)
                if isinstance(e, requests.HTTPError) and resp is not None and 400 <= resp.status_code < 500 and resp.status_code != 429:
                    return {**checks, "error": f"NRAS: {e} (NVIDIA rejected the evidence now; --archival judges it at its capture time)",
                            "outcome": ("cant_certify", "evidence_unavailable")}
                if archival and isinstance(archival.get("nras"), dict):
                    st_nras, val = _check_nras_archival()
                    if st_nras == "ok":
                        checks["nras_ok"] = True
                    elif st_nras == "refused":
                        return {**checks, "nras_ok": False, "error": f"NRAS: {val}", "outcome": ("refused", "attestation_invalid")}
                    elif st_nras == "unpinned":
                        return {**checks, "error": f"NRAS: {e}; {val}", "outcome": ("cant_certify", "nras_key_unapproved")}
                    else:
                        return {**checks, "error": f"NRAS: {e}", "outcome": ("cant_certify", "evidence_unavailable")}
                else:
                    return {**checks, "error": f"NRAS: {e}", "outcome": ("cant_certify", "evidence_unavailable")}
            if not checks["nras_ok"]:
                return {**checks, "outcome": ("refused", "attestation_invalid")}
    checks["tcb"] = tcb
    return {**checks, "td": td, "outcome": ("accepted",) if tcb == "clean" else ("accepted_with_warning",)}


_ORIG_CHECK_REPORT = check_report


def is_tee_model(model_id: str, catalog: dict | None = None) -> bool:
    """Catalog says verifiable + attestationSupported; external models (OpenAI, Anthropic, ...) don't."""
    catalog = catalog or _http.get(CATALOG_URL, timeout=30).json()
    for m in catalog["models"]:
        if m.get("modelId") == model_id:
            md = m.get("metadata", {})
            return bool(md.get("verifiable") and md.get("attestationSupported"))
    return False
