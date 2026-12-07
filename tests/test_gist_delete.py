"""Secret gist host via GitHub REST API: token resolution, secret-free errors/logs, create, and deletion retries."""
import base64
import subprocess

import pytest
import requests

from fuin import near, owner, tee, tooling


class Resp:
    def __init__(self, status_code=200, body=None, text="", headers=None):
        self.status_code = status_code
        self._body = body
        self.text = text
        self.headers = headers or {}

    def json(self):
        return self._body


def _created(gid="abc123", raw_url="https://gist.githubusercontent.com/u/abc123/raw/round.b64"):
    return Resp(201, {"id": gid, "files": {"round.b64": {"raw_url": raw_url}}})


def test_token_precedence_and_gh_fallback(monkeypatch):
    monkeypatch.setenv("FUIN_GIST_TOKEN", "tok-fuin")
    monkeypatch.setenv("GITHUB_TOKEN", "tok-gh-env")
    monkeypatch.setattr(tee.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("should not call gh")))
    assert tee._gist_token_with_source() == ("tok-fuin", "FUIN_GIST_TOKEN")
    assert tee.gist_token_source() == "FUIN_GIST_TOKEN"

    monkeypatch.delenv("FUIN_GIST_TOKEN")
    assert tee._gist_token_with_source() == ("tok-gh-env", "GITHUB_TOKEN")
    assert tee.gist_token_source() == "GITHUB_TOKEN"

    monkeypatch.delenv("GITHUB_TOKEN")
    seen_cmd = []

    def fake_run(cmd, **kw):
        seen_cmd.append((cmd, kw.get("stdin")))
        return subprocess.CompletedProcess(cmd, 0, "tok-from-cli\n", "")

    monkeypatch.setattr(tee.subprocess, "run", fake_run)
    assert tee._gist_token_with_source() == ("tok-from-cli", "gh")
    assert seen_cmd == [(["gh", "auth", "token"], subprocess.DEVNULL)]

    # Missing gh binary cleanly returns (None, None) and raises a helpful error
    monkeypatch.setattr(tee.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("gh")))
    assert tee._gist_token_with_source() == (None, None)
    with pytest.raises(RuntimeError, match="FUIN_GIST_TOKEN"):
        tee.gist_host(b"ciphertext")


def test_post_secret_gist_and_delete_success(monkeypatch, capsys):
    secret = "ghp_SUPER_SECRET_TOKEN_12345"
    monkeypatch.setenv("FUIN_GIST_TOKEN", secret)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    posts, deletes = [], []

    def post(url, **kw):
        posts.append((url, kw))
        return _created()

    def delete(url, **kw):
        deletes.append((url, kw))
        return Resp(204)

    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setattr(requests, "delete", delete)
    url, encoding, cleanup = tee.gist_host(b"ciphertext")
    assert (url, encoding) == ("https://gist.githubusercontent.com/u/abc123/raw/round.b64", "base64")
    assert len(posts) == 1
    purl, pkw = posts[0]
    assert purl == "https://api.github.com/gists"
    assert pkw["headers"]["Authorization"] == f"Bearer {secret}"
    assert pkw["json"]["public"] is False
    assert base64.b64decode(pkw["json"]["files"]["round.b64"]["content"]) == b"ciphertext"

    cleanup()
    assert len(deletes) == 1
    assert deletes[0][0] == "https://api.github.com/gists/abc123"
    assert deletes[0][1]["headers"]["Authorization"] == f"Bearer {secret}"
    out = capsys.readouterr()
    assert out.out == "" and out.err == ""


def test_delete_retries_transient_errors_and_honors_retry_after(monkeypatch, capsys):
    monkeypatch.setenv("FUIN_GIST_TOKEN", "tok-retry")
    monkeypatch.setattr(requests, "post", lambda url, **kw: _created("gid999"))
    slept = []
    monkeypatch.setattr(tee.time, "sleep", slept.append)

    seq = [
        Resp(429, text="rate limit", headers={"Retry-After": "4"}),
        requests.ConnectionError("connection reset"),
        Resp(204),
    ]
    calls = []

    def delete(url, **kw):
        calls.append(url)
        nxt = seq.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    monkeypatch.setattr(requests, "delete", delete)
    _, _, cleanup = tee.gist_host(b"data")
    cleanup()
    assert calls == ["https://api.github.com/gists/gid999"] * 3
    assert slept == [4, 2]
    assert capsys.readouterr().out == ""


def test_delete_retries_5xx_then_warns_without_leaking_token(monkeypatch, capsys):
    secret = "ghp_NEVER_LOG_THIS_98765"
    monkeypatch.setenv("FUIN_GIST_TOKEN", secret)
    monkeypatch.setattr(requests, "post", lambda url, **kw: _created("gid500"))
    slept = []
    monkeypatch.setattr(tee.time, "sleep", slept.append)
    calls = []
    monkeypatch.setattr(requests, "delete", lambda url, **kw: calls.append(url) or Resp(502, text=f"bad gateway echoing {secret}"))
    _, _, cleanup = tee.gist_host(b"data")
    cleanup()
    assert len(calls) == 3
    assert slept == [1, 2]
    out = capsys.readouterr().out
    assert "gid500 was not deleted (HTTP 502" in out
    assert secret not in out


def test_delete_4xx_is_not_retried_and_never_silent_or_leaking(monkeypatch, capsys):
    secret = "ghp_ALSO_NEVER_LOG_55555"
    monkeypatch.setenv("FUIN_GIST_TOKEN", secret)
    monkeypatch.setattr(requests, "post", lambda url, **kw: _created("abc123"))
    calls = []
    monkeypatch.setattr(requests, "delete", lambda url, **kw: calls.append(url) or Resp(404, text=f"Not Found ({secret})"))
    _, _, cleanup = tee.gist_host(b"ciphertext")
    cleanup()
    assert len(calls) == 1
    out = capsys.readouterr().out
    assert "abc123 was not deleted (HTTP 404" in out
    assert secret not in out


def test_create_failure_never_leaks_token(monkeypatch):
    secret = "ghp_CREATE_SECRET_44444"
    monkeypatch.setenv("FUIN_GIST_TOKEN", secret)
    monkeypatch.setattr(requests, "post", lambda url, **kw: Resp(401, text=f"Bad credentials {secret}"))
    with pytest.raises(RuntimeError) as exc:
        tee.gist_host(b"ciphertext")
    assert "HTTP 401" in str(exc.value)
    assert secret not in str(exc.value)

    monkeypatch.setattr(requests, "post", lambda url, **kw: (_ for _ in ()).throw(requests.ConnectionError(f"boom {secret}")))
    with pytest.raises(RuntimeError) as exc2:
        tee.gist_host(b"ciphertext")
    assert secret not in str(exc2.value)


def test_prerequisites_accept_env_token_without_gh_cli(monkeypatch):
    secret = "ghp_PREREQ_SECRET_77777"
    monkeypatch.setenv("FUIN_GIST_TOKEN", secret)
    monkeypatch.setenv("NEARAI_API_KEY", "test-key")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(tooling.shutil, "which", lambda cmd: None if cmd == "gh" else f"/usr/bin/{cmd}")
    monkeypatch.setattr(owner, "attestation_policy", lambda: {"models": {"Qwen/Qwen3.8-27B": {}}})
    monkeypatch.setattr(near, "code_hash", lambda a: near.REGISTRY["code_hash"])
    monkeypatch.setattr(near, "access_key_count", lambda a: 0)
    monkeypatch.setattr(tee.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("gh")))
    res = tooling.prerequisites(None, ["Qwen/Qwen3.8-27B"], mode="tee", host="gist")
    gist_line = [msg for ok, msg in res if "FUIN_GIST_TOKEN" in msg and ok is True]
    assert len(gist_line) == 1 and all(ok is not False for ok, _ in res)
    assert all(secret not in msg for _, msg in res)
