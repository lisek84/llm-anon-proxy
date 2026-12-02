"""Live dashboard: event bus, masking, and routes (not swallowed by catch-all)."""
import os
import tempfile
from pathlib import Path

import httpx
import pytest

_TMP = tempfile.mkdtemp(prefix="anonproxy-ui-")
os.environ["ANONPROXY_DATA_DIR"] = _TMP
os.environ["ANONPROXY_DB"] = os.path.join(_TMP, "t.db")
os.environ["ANONPROXY_DICT"] = os.path.join(_TMP, "dict.yaml")
with open(os.environ["ANONPROXY_DICT"], "w") as f:
    f.write("keywords:\n  - example\n")

from anonproxy import events, webui, vault, dictionary  # noqa: E402
from anonproxy.config import config  # noqa: E402
from anonproxy.main import app  # noqa: E402

_MY_DB = os.environ["ANONPROXY_DB"]
_MY_DICT = os.environ["ANONPROXY_DICT"]


@pytest.fixture(autouse=True)
def _ctx():
    config.CONTEXT_ID = "uitest"
    config.DB_PATH = Path(_MY_DB)
    config.DICT_PATH = Path(_MY_DICT)
    config.UI_ENABLED = True
    config.UI_SHOW_ORIGINALS = False
    vault.init()
    dictionary.load()
    yield


def test_event_bus_since_and_snapshot():
    events.emit_catch("tool_result", "DOMAIN", "secret-host.example", "fake.example")
    snap = events.snapshot()
    assert snap["last_id"] > 0
    assert any(e.get("type") == "DOMAIN" for e in snap["recent"])
    assert events.since(snap["last_id"]) == []  # nothing newer yet


def test_uiauth_states_and_fail_closed(tmp_path, monkeypatch):
    from anonproxy import uiauth
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    # no file → open
    assert uiauth._state()[0] == "open" and not uiauth.required()
    # a configured viewer → login required, file is valid JSON and 0600
    uiauth.add_user("alice", "hunter2hunter")
    assert uiauth._state()[0] == "auth" and uiauth.required()
    import json as _json
    assert "alice" in _json.loads((tmp_path / "ui-users.json").read_text())
    # corrupt file → 'error' and STILL required (must not fall open)
    (tmp_path / "ui-users.json").write_text("{ this is not json")
    assert uiauth._state()[0] == "error" and uiauth.required()


def test_uiauth_corrupt_file_returns_503(tmp_path, monkeypatch):
    from anonproxy import uiauth
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    (tmp_path / "ui-users.json").write_text("not valid json {{")

    class _Req:
        headers: dict = {}
    resp = uiauth.challenge_if_needed(_Req())
    assert resp is not None and resp.status_code == 503   # fail closed, not open


def test_serialize_masks_by_default():
    e = {"id": 1, "kind": "catch", "ts": 0, "source": "message",
         "type": "DOMAIN", "original": "secret-host.example", "surrogate": "fake.example"}
    config.UI_SHOW_ORIGINALS = False
    masked = webui._serialize(e)
    assert masked["original"] != "secret-host.example"
    assert masked["surrogate"] == "fake.example"       # surrogate never masked
    config.UI_SHOW_ORIGINALS = True
    shown = webui._serialize(e)
    assert shown["original"] == "secret-host.example"


@pytest.mark.asyncio
async def test_ui_routes_served_not_forwarded():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://proxy") as c:
        page = await c.get("/ui")
        assert page.status_code == 200 and "llm-anon-proxy" in page.text
        stats = await c.get("/ui/stats")
        assert stats.status_code == 200
        body = stats.json()
        assert "stats" in body and "recent" in body and body["show_originals"] is False


# ── /ui/settings control plane ────────────────────────────────────────────────
import base64 as _b64  # noqa: E402

from anonproxy import settings as _settings, uiauth as _uiauth  # noqa: E402

_AUTH = {"Authorization": "Basic " + _b64.b64encode(b"admin:password123").decode()}


@pytest.fixture
def _clean_settings():
    # config is a process-global singleton shared with every other test module,
    # so snapshot the editable keys and restore them, and clear the overlay files.
    snap = {k: getattr(config, k) for k in _settings.EDITABLE}
    for fn in ("settings.json", "settings.log.jsonl", "ui-users.json"):
        try:
            (Path(_TMP) / fn).unlink()
        except FileNotFoundError:
            pass
    config.DATA_DIR = Path(_TMP)
    yield
    for k, v in snap.items():
        setattr(config, k, v)
    for fn in ("settings.json", "settings.log.jsonl", "ui-users.json"):
        try:
            (Path(_TMP) / fn).unlink()
        except FileNotFoundError:
            pass


def _full_hot_form() -> dict:
    """Mirror the browser: submit the current value of every editable field."""
    out = {}
    for k, spec in _settings.EDITABLE.items():
        val = getattr(config, k)
        if spec.type == "bool":
            if val:
                out[k] = "on"            # unchecked boxes are simply absent
        else:
            out[k] = str(val)
    return out


@pytest.mark.asyncio
async def test_settings_page_served_readonly_when_open(_clean_settings):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://proxy") as c:
        r = await c.get("/ui/settings")
        assert r.status_code == 200
        assert "settings" in r.text and "Read-only" in r.text
        # the env-only switch is present but explained, never an editable toggle
        assert "ANONPROXY_UI_SHOW_ORIGINALS" in r.text


@pytest.mark.asyncio
async def test_settings_write_refused_without_admin(_clean_settings):
    # open state (no users): a write must NOT be allowed — the agent shares loopback
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://proxy") as c:
        r = await c.post("/ui/settings", data={"INJECT_HINT": "on"})
        assert r.status_code == 403 and "admin" in r.text.lower()


@pytest.mark.asyncio
async def test_settings_write_requires_auth_then_applies(_clean_settings):
    _uiauth.add_user("admin", "password123")
    assert config.INJECT_HINT is False
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://proxy") as c:
        # no credentials -> 401
        r = await c.post("/ui/settings", data=_full_hot_form() | {"INJECT_HINT": "on"})
        assert r.status_code == 401
        # with credentials -> applied live + persisted, 303 back to the page
        r = await c.post("/ui/settings", data=_full_hot_form() | {"INJECT_HINT": "on"},
                         headers=_AUTH, follow_redirects=False)
        assert r.status_code == 303
        assert config.INJECT_HINT is True
        assert _settings.load_overrides().get("INJECT_HINT") is True


@pytest.mark.asyncio
async def test_settings_post_cannot_touch_env_only_keys(_clean_settings):
    _uiauth.add_user("admin", "password123")
    config.UI_SHOW_ORIGINALS = False
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://proxy") as c:
        # even smuggled into the form, an env-only key is ignored (not in EDITABLE)
        await c.post("/ui/settings", data=_full_hot_form() | {"UI_SHOW_ORIGINALS": "on"},
                     headers=_AUTH)
    assert config.UI_SHOW_ORIGINALS is False
    assert "UI_SHOW_ORIGINALS" not in _settings.load_overrides()


@pytest.mark.asyncio
async def test_settings_cross_origin_post_refused(_clean_settings):
    _uiauth.add_user("admin", "password123")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://proxy") as c:
        r = await c.post("/ui/settings", data={"INJECT_HINT": "on"},
                         headers=_AUTH | {"Origin": "http://evil.example", "Host": "proxy"})
        assert r.status_code == 403


@pytest.mark.asyncio
async def test_settings_user_management(_clean_settings):
    _uiauth.add_user("admin", "password123")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://proxy") as c:
        r = await c.post("/ui/settings/users",
                         data={"action": "add", "user": "bob", "password": "longenough"},
                         headers=_AUTH, follow_redirects=False)
        assert r.status_code == 303 and "bob" in _uiauth.list_users()
        # too-short password rejected
        r = await c.post("/ui/settings/users",
                         data={"action": "add", "user": "x", "password": "short"},
                         headers=_AUTH, follow_redirects=False)
        assert "err=" in str(r.headers.get("location")) and "x" not in _uiauth.list_users()
        # removal works
        await c.post("/ui/settings/users", data={"action": "remove", "user": "bob"},
                     headers=_AUTH)
        assert "bob" not in _uiauth.list_users()
