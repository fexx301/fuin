"""Archival verification evidence for certificate v2 and <cert>.archival.json sidecars.

Everything in an archival block is cryptographically verified; nothing in it is trusted on its own:
- tdx_collaterals: Intel PCS collateral (without quote-specific PCK chain), checked against Intel's root CA at fetched_at.
- nras: NVIDIA ES384 EAT verdict token, checked at fetched_at ONLY against pinned policy/nras-jwks.json (never from the cert).
- compose_files: raw compose YAML bytes, checked against the TDX-attested file_sha256.
- slsa_bundles: Sigstore bundles keyed by image digest, checked against pinned policy/sigstore-trusted-root.json.
"""

import base64
from datetime import UTC, datetime
import gzip
import hashlib
import json
from pathlib import Path
import re
import threading
import time
import zlib

import requests

from fuin import attestation as A
from fuin import provenance as P

ARCHIVAL_VERSION = "fuin-archival-v1"
UNPINNED = "nras_key_unapproved"  # CAN'T CERTIFY: a genuine NVIDIA key not yet reviewed into policy/nras-jwks.json
MAX_COMPOSE_BYTES = 4 * 1024 * 1024  # cap decompressed compose YAML size against zip-bombs
TDX_COLLATERAL_FIELDS = (
    "tcb_info_issuer_chain",
    "tcb_info",
    "tcb_info_signature",
    "qe_identity_issuer_chain",
    "qe_identity",
    "qe_identity_signature",
    "root_ca_crl",
    "pck_crl",
    "pck_crl_issuer_chain",
)
ARCHIVAL_KEYS = {"v", "captured_at", "tdx_collaterals", "nras", "compose_files", "slsa_bundles"}
TDX_KEY_RE = re.compile(r"^(?:TDX|SGX):[0-9A-F]{12}:(?:platform|processor)$")
COMPOSE_KEY_RE = re.compile(r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}:.+$")
DIGEST_KEY_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class UsageTracker:
    """Thread-safe record of which services relied on archival evidence and their earliest evidence timestamp."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._used: dict[str, int] = {}

    def record(self, service: str, ts: int) -> None:
        t = int(ts)
        with self._lock:
            prev = self._used.get(service)
            if prev is None or t < prev:
                self._used[service] = t

    def summary(self) -> dict | None:
        with self._lock:
            if not self._used:
                return None
            as_of_unix = min(self._used.values())
            services = sorted(self._used)
        as_of = datetime.fromtimestamp(as_of_unix, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"as_of": as_of, "as_of_unix": as_of_unix, "services": services}

    def used_service(self, service: str) -> bool:
        with self._lock:
            return service in self._used


def sidecar_path(cert_path: Path) -> Path:
    """Canonical sidecar path next to a certificate: foo.json -> foo.archival.json."""
    return cert_path.with_suffix(".archival.json")


def find_sidecar(cert_path: Path) -> Path | None:
    """Locate an adjacent sidecar (<stem>.archival.json, or <name>.archival.json)."""
    for cand in (sidecar_path(cert_path), Path(f"{cert_path}.archival.json")):
        if cand != cert_path and cand.is_file():
            return cand
    return None


def filter_cli_certs(paths: list[str]) -> list[str]:
    """Skip *.archival.json entries produced by shell globs (e.g. examples/cert-*.json) when their companion
    certificate is also in the list. Explicit standalone sidecars are NOT skipped (and are refused as invalid certs)."""
    resolved = {str(Path(p)) for p in paths}
    out = []
    for p in paths:
        if p.endswith(".archival.json"):
            base = p.removesuffix(".archival.json")
            if str(Path(base + ".json")) in resolved or str(Path(base)) in resolved:
                continue
        out.append(p)
    return out


def decode_compose_entry(val: str) -> bytes:
    """Decode an archival compose_files entry (plain base64 or 'gz:' + base64 gzip) with a 4 MiB bomb cap."""
    if not isinstance(val, str):
        raise ValueError("compose entry must be a string")
    if val.startswith("gz:"):
        raw_gz = base64.b64decode(val[3:], validate=True)
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = d.decompress(raw_gz, MAX_COMPOSE_BYTES + 1)
        if len(out) > MAX_COMPOSE_BYTES or d.unconsumed_tail:
            raise ValueError("decompressed compose file exceeds limit")
        out += d.flush()
        if len(out) > MAX_COMPOSE_BYTES or not d.eof:
            raise ValueError("truncated or oversized gzip compose file")
        return out
    raw = base64.b64decode(val, validate=True)
    if len(raw) > MAX_COMPOSE_BYTES:
        raise ValueError("compose file exceeds limit")
    return raw


def encode_compose_entry(raw: bytes) -> str:
    """Encode raw compose bytes: gzip+base64 when smaller (typical ~5x reduction on large YAML), else plain base64."""
    gz = "gz:" + base64.b64encode(gzip.compress(raw, compresslevel=9, mtime=0)).decode("ascii")
    plain = base64.b64encode(raw).decode("ascii")
    return gz if len(gz) < len(plain) else plain


def validate_archival(arch, need, refuse_attestation) -> None:
    """Strict schema check for an archival block (inline v2 or sidecar).

    Calls `refuse_attestation()` if a certificate tries to carry its own NVIDIA signing keys (`jwks`/`keys` in `nras`),
    and `need(cond, where)` for all other schema constraints.
    """
    need(isinstance(arch, dict), "archival")
    need(set(arch) <= ARCHIVAL_KEYS, "archival")
    need(arch.get("v") == ARCHIVAL_VERSION, "archival.v")
    need(type(arch.get("captured_at")) is int and arch["captured_at"] > 0, "archival.captured_at")

    if "tdx_collaterals" in arch:
        tc = arch["tdx_collaterals"]
        need(isinstance(tc, dict), "archival.tdx_collaterals")
        for k, entry in tc.items():
            w = f"archival.tdx_collaterals[{k}]"
            need(isinstance(k, str) and TDX_KEY_RE.fullmatch(k) is not None, w)
            need(isinstance(entry, dict) and set(entry) == {"fetched_at", "collateral"}, w)
            need(type(entry["fetched_at"]) is int and entry["fetched_at"] > 0, f"{w}.fetched_at")
            coll = entry["collateral"]
            need(isinstance(coll, dict) and "pck_certificate_chain" not in coll, f"{w}.collateral")
            for f in TDX_COLLATERAL_FIELDS:
                need(isinstance(coll.get(f), str) and len(coll[f]) > 0, f"{w}.collateral.{f}")

    if "nras" in arch:
        nr = arch["nras"]
        need(isinstance(nr, dict), "archival.nras")
        # A certificate carrying its own NVIDIA key set would verify itself: always refuse as attestation_invalid.
        if "jwks" in nr or "keys" in nr:
            refuse_attestation()
        need(set(nr) == {"fetched_at", "token"}, "archival.nras")
        need(type(nr["fetched_at"]) is int and nr["fetched_at"] > 0, "archival.nras.fetched_at")
        need(isinstance(nr["token"], str) and nr["token"].count(".") == 2, "archival.nras.token")

    if "compose_files" in arch:
        cf = arch["compose_files"]
        need(isinstance(cf, dict), "archival.compose_files")
        for k, v in cf.items():
            w = f"archival.compose_files[{k}]"
            need(isinstance(k, str) and COMPOSE_KEY_RE.fullmatch(k) is not None, w)
            need(isinstance(v, str), w)
            try:
                decode_compose_entry(v)
            except (ValueError, zlib.error):
                need(False, w)

    if "slsa_bundles" in arch:
        sb = arch["slsa_bundles"]
        need(isinstance(sb, dict), "archival.slsa_bundles")
        for k, v in sb.items():
            w = f"archival.slsa_bundles[{k}]"
            need(isinstance(k, str) and DIGEST_KEY_RE.fullmatch(k) is not None, w)
            need(isinstance(v, dict), w)


def _active_reports(cert: dict) -> list[dict]:
    r = cert["run"]
    used = {it["signature"]["signing_address"].lower() for it in r["items"]}
    reps = [c for c in r["model_report"]["model_attestations"]
            if str(c.get("signing_address", "")).lower() in used and c.get("model_name") == r["model_id"]]
    return reps or [c for c in r["model_report"]["model_attestations"] if str(c.get("signing_address", "")).lower() in used]


def verify_archival_integrity(cert: dict, arch: dict, *, nras_jwks: dict | None = None) -> tuple[str | None, str | None]:
    """Verify every piece of archival evidence present in `arch` locally (zero network).

    Returns (None, None) when every present archival item is valid, (refusal_code, detail) on the first tamper, or
    (UNPINNED, detail) when the only problem is an NVIDIA token signed by a key policy/nras-jwks.json doesn't pin yet
    (a CAN'T CERTIFY, checked last so tampering elsewhere still refuses).
    """
    r = cert["run"]
    nonce = r["preflight_nonce"].lower()
    unpinned = None

    # 1. NVIDIA NRAS archival token: verified ONLY against pinned policy/nras-jwks.json at its fetch time.
    if "nras" in arch:
        nr = arch["nras"]
        if not isinstance(nr, dict) or "jwks" in nr or "keys" in nr:
            return "attestation_invalid", "certificate must not supply NVIDIA signing keys"
        kid = A.nras_unpinned_kid(nr["token"], nras_jwks)
        if kid:
            unpinned = f"archival NVIDIA token signed by key {kid}, which policy/nras-jwks.json does not pin yet"
        elif not A.nras_token_ok(nr["token"], nonce, now=float(nr["fetched_at"]), pinned_only=True, jwks_policy=nras_jwks):
            return "attestation_invalid", "archival NVIDIA NRAS verdict token failed verification against pinned policy/nras-jwks.json"

    # 2. Intel TDX collaterals: verify every certificate quote whose (type, fmspc, ca) is bundled.
    tc = arch.get("tdx_collaterals") or {}
    if tc:
        reps = _active_reports(cert)
        checked_keys: set[str] = set()
        for rep in reps:
            for qhex in (rep.get("intel_quote"), (rep.get("compose_manager_attestation") or {}).get("quote")):
                if not qhex:
                    continue
                try:
                    k, _raw, _pem = A.quote_key(qhex)
                except (ValueError, TypeError):
                    return "attestation_invalid", "malformed TDX quote"
                if k in tc:
                    try:
                        A.verify_quote_archival(qhex, tc)
                    except (ValueError, TypeError) as e:
                        return "attestation_invalid", f"archival Intel collateral invalid for {k}: {str(e)[:160]}"
                    checked_keys.add(k)
        ev = r.get("evidence") or {}
        for ek in ("tee_score", "tee_ground", "tee_asked", "tee_asked_check"):
            eobj = ev.get(ek)
            if not isinstance(eobj, dict) or not isinstance(eobj.get("record"), dict):
                continue
            tq = eobj["record"].get("tdx_quote")
            if not isinstance(tq, str):
                continue
            try:
                qhex = base64.b64decode(tq, validate=True).hex()
                k, _raw, _pem = A.quote_key(qhex)
            except (ValueError, TypeError):
                return "tee_attestation_invalid", f"malformed {ek} TDX quote"
            if k in tc:
                try:
                    A.verify_quote_archival(qhex, tc)
                except (ValueError, TypeError) as e:
                    return "tee_attestation_invalid", f"archival Intel collateral invalid for {k}: {str(e)[:160]}"
                checked_keys.add(k)

    # 3. Compose files: verify every bundled compose file referenced by compose_manager_attestation against file_sha256.
    cf = arch.get("compose_files") or {}
    if cf:
        for rep in _active_reports(cert):
            cma = rep.get("compose_manager_attestation")
            if not isinstance(cma, dict) or not isinstance(cma.get("actions"), list):
                continue
            try:
                repo = P._repo(rep)
            except P.TraceUnavailable:
                continue
            for act in cma["actions"]:
                if not isinstance(act, dict) or not act.get("commit") or not act.get("file"):
                    continue
                ck = P.compose_key(repo, act["commit"], act["file"])
                if ck in cf:
                    raw = decode_compose_entry(cf[ck])
                    if act.get("file_sha256") and hashlib.sha256(raw).hexdigest() != act["file_sha256"]:
                        return "attestation_invalid", f"archival compose file {ck} does not match logged file_sha256"

    # 4. SLSA bundles: verify every bundled Sigstore bundle against policy/sigstore-trusted-root.json and its keyed digest.
    sb = arch.get("slsa_bundles") or {}
    for digest, bundle in sb.items():
        try:
            P.verify_slsa_bundle(json.dumps(bundle, separators=(",", ":")).encode("utf-8"), digest)
        except P.ProvenanceInvalid as e:
            return "provenance_invalid", f"archival SLSA bundle invalid for {digest}: {e}"

    return (UNPINNED, unpinned) if unpinned else (None, None)


def collect(cert: dict, *, captured_jwks: dict[str, dict] | None = None) -> dict:
    """Capture live archival evidence (Intel TDX collaterals, NVIDIA NRAS token, compose files, SLSA bundles)
    for `cert`. Credential-free. If `captured_jwks` is given, records the NVIDIA signing JWK used."""
    captured_at = int(time.time())
    r = cert["run"]
    nonce = r["preflight_nonce"].lower()
    reps = _active_reports(cert)
    if len(reps) != 1:
        raise RuntimeError(f"expected 1 active model attestation report for {r['model_id']}, found {len(reps)}")
    rep = reps[0]

    # 1. Intel TDX collaterals for model quote, compose-manager quote, and all OutLayer TEE quotes.
    tdx_collaterals: dict[str, dict] = {}
    quote_hexes = [rep["intel_quote"]]
    if (rep.get("compose_manager_attestation") or {}).get("quote"):
        quote_hexes.append(rep["compose_manager_attestation"]["quote"])
    ev = r.get("evidence") or {}
    for ek in ("tee_score", "tee_ground", "tee_asked", "tee_asked_check"):
        eobj = ev.get(ek)
        if isinstance(eobj, dict) and isinstance(eobj.get("record"), dict) and isinstance(eobj["record"].get("tdx_quote"), str):
            quote_hexes.append(base64.b64decode(eobj["record"]["tdx_quote"]).hex())
    for qhex in quote_hexes:
        k, raw, pem = A.quote_key(qhex)
        if k in tdx_collaterals:
            continue
        pcs_dict, fetched_at = A.fetch_collateral_pcs(raw, k, pem)
        tdx_collaterals[k] = {"fetched_at": int(fetched_at), "collateral": pcs_dict}

    # 2. NVIDIA NRAS signed EAT token (without bundling any JWKS!).
    tok, tok_ts, used_jwk = A.nras_fetch_token(rep["nvidia_payload"], nonce)
    if captured_jwks is not None and used_jwk is not None:
        captured_jwks[used_jwk["kid"]] = {
            k: used_jwk[k] for k in ("kty", "crv", "kid", "x", "y") if k in used_jwk
        }
    nras = {"fetched_at": int(tok_ts), "token": tok}

    # 3. Compose files referenced by trace (exact raw bytes checked against file_sha256).
    compose_files: dict[str, str] = {}
    tr = P.trace(rep, nonce)
    repo = tr["repo"]
    cma = rep.get("compose_manager_attestation") or {}
    coords = []
    # Keep every compose file read during replay: actions omitting `services` AND latest `compose_up` actions.
    latest: dict[str, dict] = {}
    for act in reversed(cma.get("actions") or []):
        if act.get("action") not in (P.UP, P.DOWN):
            continue
        if not act.get("services"):
            coords.append((act["commit"], act["file"], act.get("file_sha256")))
            raw = P._fetch_compose_bytes(repo, act["commit"], act["file"])
            names = list((P._parse_compose(raw, hashlib.sha256(raw).hexdigest()).get("services") or {}))
        else:
            names = act["services"]
        for name in names:
            latest.setdefault(name, act)
    for act in latest.values():
        if act.get("action") == P.UP:
            coords.append((act["commit"], act["file"], act.get("file_sha256")))
    for commit, path, want_sha in dict.fromkeys(coords):
        raw = P._fetch_compose_bytes(repo, commit, path)
        if want_sha and hashlib.sha256(raw).hexdigest() != want_sha:
            raise RuntimeError(f"compose file {path}@{commit[:10]} sha256 mismatch")
        compose_files[P.compose_key(repo, commit, path)] = encode_compose_entry(raw)

    # 4. SLSA v1 Sigstore bundles for traced serving images.
    slsa_bundles: dict[str, dict] = {}
    for img in sorted({s["image"] for s in tr["services"]}):
        m = re.fullmatch(r"(?:docker\.io/)?([a-z0-9][\w.-]*(?:/[\w.-]+)?)@(sha256:[0-9a-f]{64})", img)
        if not m:
            continue
        img_repo = m.group(1) if "/" in m.group(1) else "library/" + m.group(1)
        digest = m.group(2)
        if digest in slsa_bundles:
            continue
        try:
            blob = P._slsa_bundle(img_repo, digest)
        except requests.RequestException:
            blob = None
        if blob:
            P.verify_slsa_bundle(blob, digest)
            slsa_bundles[digest] = json.loads(blob.decode("utf-8"))

    return {
        "v": ARCHIVAL_VERSION,
        "captured_at": captured_at,
        "tdx_collaterals": tdx_collaterals,
        "nras": nras,
        "compose_files": compose_files,
        "slsa_bundles": slsa_bundles,
    }
