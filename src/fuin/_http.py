"""Shared thread-safe HTTP session for verifier and RPC calls.

Reuses TCP/TLS connections across concurrent verification checks while still delegating to
`requests.get` / `requests.post` whenever a test monkeypatches them.
"""

from http.cookiejar import DefaultCookiePolicy

import requests
from requests.adapters import HTTPAdapter

_ORIG_GET = requests.get
_ORIG_POST = requests.post
_ORIG_DELETE = requests.delete


def _make_session() -> requests.Session:
    s = requests.Session()
    # Verifier calls are stateless; rejecting cookies avoids cross-thread cookie-jar mutation.
    s.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))
    adapter = HTTPAdapter(pool_connections=16, pool_maxsize=32)
    s.mount("https://", adapter)
    s.mount("http://", adapter)
    return s


SESSION = _make_session()


def get(url: str, **kwargs):
    if requests.get is not _ORIG_GET:
        return requests.get(url, **kwargs)
    return SESSION.get(url, **kwargs)


def post(url: str, **kwargs):
    if requests.post is not _ORIG_POST:
        return requests.post(url, **kwargs)
    return SESSION.post(url, **kwargs)


def delete(url: str, **kwargs):
    if requests.delete is not _ORIG_DELETE:
        return requests.delete(url, **kwargs)
    return SESSION.delete(url, **kwargs)
