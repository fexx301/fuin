import pytest

from fuin import attestation, near, provenance


@pytest.fixture(autouse=True)
def _no_rpc_cache(monkeypatch):
    """scripts/review.sh exports FUIN_CACHE_DIR; cached answers must never leak between unit tests."""
    monkeypatch.delenv("FUIN_CACHE_DIR", raising=False)
    attestation._COLLATERAL_MEM.clear()
    provenance._COMPOSE_BYTES.clear()
    provenance._COMPOSE_YAML.clear()
    provenance._SLSA_MEM.clear()
    near._MEM_CACHE.clear()
    near._TTL_CACHE.clear()
    near._DEPRECATED_UNTIL.clear()
    near._RPC_NEXT_AT = 0.0
    near._RPC_COOLDOWN_UNTIL = 0.0
    near._RPC_CUR_INTERVAL = near._RPC_MIN_INTERVAL
