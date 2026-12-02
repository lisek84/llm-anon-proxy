"""
Runtime settings overrides, editable from the dashboard (/ui/settings).

Design
------
* The source of truth stays the environment (as documented). This module adds an
  OPTIONAL overlay persisted to ``data/settings.json`` (0600, owned by the proxy
  UID — the agent can't read or write it, same as the vault).
* Precedence:  default  <  env  <  GUI override.  So a value set in the dashboard
  wins over ``.env``; the UI says so next to each field.
* If ``settings.json`` is absent, behaviour is identical to today (pure env) — a
  proxy started without ever touching the GUI keeps working exactly as before.
* ``apply_overrides()`` runs at startup and mutates the ``config`` singleton in
  place; every consumer reads ``config.ATTR`` live, so most changes take effect on
  the next request with no restart.

Security
--------
Only keys in ``EDITABLE`` (tier ``hot``) can be written from the web, and the
route layer requires an authenticated UI admin for every write — the Claude Code
agent shares loopback and would otherwise be able to reconfigure the proxy to
defeat it. Storage, isolation and originals-exposure settings are deliberately
NOT web-editable (see ``ENV_ONLY``); they stay env/CLI-only.
"""
import json
import os
import stat
import tempfile
import threading
from datetime import datetime, timezone

from .config import config

_lock = threading.Lock()


# ── Registry ──────────────────────────────────────────────────────────────────
# tier: "hot"  — editable in the GUI, applied live (no restart)
#       "restart" — shown in the GUI but changing needs a process restart (socket
#                   / TLS bind happens once at startup); env-only for now
#       "env"   — never web-editable; shown read-only WITH the reason why
class S:
    __slots__ = ("key", "env", "type", "tier", "group", "label", "help",
                 "choices", "min", "max", "reduces", "secret")

    def __init__(self, key, env, type, tier, group, label, help,
                 choices=None, min=None, max=None, reduces=False, secret=False):
        self.key, self.env, self.type, self.tier = key, env, type, tier
        self.group, self.label, self.help = group, label, help
        self.choices, self.min, self.max = choices, min, max
        self.reduces, self.secret = reduces, secret


SPEC: list[S] = [
    # ── Detection layers ──────────────────────────────────────────────────────
    S("SUBDOMAIN_POLICY", "ANONPROXY_SUBDOMAIN_POLICY", "choice", "hot", "Detection",
      "Sub-domain handling", "preserve = keep sub-labels literal (model sees infra "
      "structure, but names like prod-db01/vpn leak); mask = replace each sub-label "
      "with an inert token (hides names, keeps shape).", choices=["preserve", "mask"]),
    S("DETECT_PL_ID", "ANONPROXY_DETECT_PL_ID", "bool", "hot", "Detection",
      "Detect Polish IDs (PESEL/NIP/REGON)", "PESEL + REGON-14 bare, plus NIP/REGON-9 "
      "in a clear context. Validated by checksum.", reduces=True),
    S("DETECT_PL_ID_BARE", "ANONPROXY_DETECT_PL_ID_BARE", "bool", "hot", "Detection",
      "Also flag bare 10-digit NIP / 9-digit REGON", "Higher recall, but ~9% of "
      "timestamps/phone numbers get over-anonymized (safe direction — round-trips)."),
    # ── Local LLM layer ───────────────────────────────────────────────────────
    S("LLM_ENABLED", "ANONPROXY_LLM", "bool", "hot", "Local LLM",
      "Enable the LLM detection layer", "Catches contextual names (bare hostnames, "
      "org/person names) the dictionary and regex miss. Needs Ollama reachable.",
      reduces=True),
    S("LLM_FAIL_CLOSED", "ANONPROXY_LLM_FAIL_CLOSED", "bool", "hot", "Local LLM",
      "Block if the LLM is enabled but unreachable", "On: refuse the request rather "
      "than forward it with only dictionary+regex. Off: fall back silently.",
      reduces=True),
    S("OLLAMA_MODEL", "ANONPROXY_OLLAMA_MODEL", "str", "hot", "Local LLM",
      "Ollama model", "e.g. qwen3.5:4b (default) or qwen3.5:9b."),
    S("OLLAMA_HOST", "ANONPROXY_OLLAMA_HOST", "str", "hot", "Local LLM",
      "Ollama host URL", "Where the proxy reaches Ollama (http://host:11434)."),
    S("OLLAMA_TIMEOUT", "ANONPROXY_OLLAMA_TIMEOUT", "int", "hot", "Local LLM",
      "Ollama timeout (seconds)", "Per-call timeout for the LLM layer.", min=1, max=600),
    # ── Fail-closed blocking ──────────────────────────────────────────────────
    S("BLOCK_UNSCANNABLE", "ANONPROXY_BLOCK_UNSCANNABLE", "bool", "hot", "Fail-closed",
      "Block unscannable content", "Refuse requests carrying image blocks or binary "
      "document blocks that can't be scrubbed."),
    S("BLOCK_UNKNOWN_ENDPOINTS", "ANONPROXY_BLOCK_UNKNOWN", "bool", "hot", "Fail-closed",
      "Block un-anonymized endpoints", "Refuse any endpoint other than /v1/messages "
      "and count_tokens (which are forwarded raw otherwise)."),
    S("BLOCK_MCP_SERVERS", "ANONPROXY_BLOCK_MCP", "bool", "hot", "Fail-closed",
      "Block requests with remote MCP servers", "An mcp_servers url + token can't be "
      "anonymized (Anthropic needs the real values). On: refuse such requests."),
    # ── Dashboard / model ─────────────────────────────────────────────────────
    S("UI_VERBOSE", "ANONPROXY_UI_VERBOSE", "bool", "hot", "Dashboard",
      "Verbose feed", "Re-show caught values on every request, not only the first "
      "time they enter the vault."),
    S("INJECT_HINT", "ANONPROXY_INJECT_HINT", "bool", "hot", "Dashboard",
      "Inject the placeholder hint", "Add a short note to the system prompt telling "
      "the model to treat surrogates as real values and not speculate about them."),
    S("AUDIT_ENABLED", "ANONPROXY_AUDIT", "bool", "hot", "Dashboard",
      "Write the audit log", "The data/audit.log.jsonl trace of every value caught "
      "(real values, 0600, never served over HTTP). Off = no trace to review.",
      reduces=True),
    S("CONTEXT_ID", "ANONPROXY_CONTEXT", "str", "hot", "Dashboard",
      "Context (engagement) id", "Switches the vault namespace. Mappings are isolated "
      "per context; changing this starts a fresh set."),

    # ── restart-required (socket / TLS bind once at startup) — env-only for now ──
    S("HOST", "ANONPROXY_HOST", "str", "restart", "Network / TLS",
      "Listen host", "127.0.0.1 only unless you deliberately expose it.", secret=False),
    S("PORT", "ANONPROXY_PORT", "int", "restart", "Network / TLS",
      "Listen port", "", min=1, max=65535),
    S("TOKEN", "ANONPROXY_TOKEN", "str", "restart", "Network / TLS",
      "URL path-prefix token", "Shared secret required on every request for non-"
      "loopback deploys.", secret=True),
    S("TLS", "ANONPROXY_TLS", "bool", "restart", "Network / TLS",
      "Enable TLS", "Serve https:// (self-signed into data/, or your own cert/key)."),
    S("TLS_CERT", "ANONPROXY_TLS_CERT", "str", "restart", "Network / TLS",
      "TLS cert path", "Your fullchain.pem (leave blank for self-signed)."),
    S("TLS_KEY", "ANONPROXY_TLS_KEY", "str", "restart", "Network / TLS",
      "TLS key path", "Your privkey.pem."),
    S("TLS_SAN", "ANONPROXY_TLS_SAN", "str", "restart", "Network / TLS",
      "Self-signed SAN(s)", "Host names / IPs for the generated cert (comma-separated)."),

    # ── env-only (never web-editable) — shown read-only with the reason why ──────
    S("UI_SHOW_ORIGINALS", "ANONPROXY_UI_SHOW_ORIGINALS", "bool", "env", "Protected (env only)",
      "Show real values in the dashboard",
      "ENV-ONLY ON PURPOSE. This turns /ui into a full de-anonymization oracle over "
      "HTTP. The Claude Code agent shares loopback and could POST a toggle itself, so "
      "it must never be web-flippable — it stays a deliberate deployment choice set "
      "via ANONPROXY_UI_SHOW_ORIGINALS."),
    S("UPSTREAM_URL", "ANONPROXY_UPSTREAM", "str", "env", "Protected (env only)",
      "Upstream API URL", "ENV-ONLY: redirecting upstream could exfiltrate traffic, so "
      "it is never web-editable. Set ANONPROXY_UPSTREAM."),
    S("ISOLATION", "ANONPROXY_ISOLATION", "choice", "env", "Protected (env only)",
      "Isolation mode", "ENV-ONLY: this is the check that protects the vault from the "
      "agent. A web toggle could disable it. Set ANONPROXY_ISOLATION.",
      choices=["off", "warn", "enforce"]),
    S("UI_ENABLED", "ANONPROXY_UI", "bool", "env", "Protected (env only)",
      "Dashboard enabled", "ENV-ONLY: set ANONPROXY_UI."),
]

_BY_KEY = {s.key: s for s in SPEC}
EDITABLE = {s.key: s for s in SPEC if s.tier == "hot"}

# Baseline = the env/default value of each key at import, BEFORE any override is
# applied. Used to decide whether a submitted value is an override or just the
# baseline (then we drop it from the overlay, keeping settings.json minimal).
_BASELINE: dict = {s.key: getattr(config, s.key, None) for s in SPEC}


def _path():
    return config.DATA_DIR / "settings.json"


def _log_path():
    return config.DATA_DIR / "settings.log.jsonl"


def load_overrides() -> dict:
    p = _path()
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_overrides(data: dict) -> None:
    p = _path()
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".settings.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)  # 0600
        os.replace(tmp, p)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _coerce(spec: S, raw):
    """Validate + convert a raw (str/bool) value to the typed value, or raise."""
    if spec.type == "bool":
        if isinstance(raw, bool):
            return raw
        return str(raw).strip().lower() in ("1", "true", "on", "yes")
    if spec.type == "int":
        v = int(str(raw).strip())
        if spec.min is not None:
            v = max(spec.min, v)
        if spec.max is not None:
            v = min(spec.max, v)
        return v
    if spec.type == "choice":
        v = str(raw).strip().lower()
        if v not in spec.choices:
            raise ValueError(f"{spec.key} must be one of {spec.choices}")
        return v
    return str(raw).strip()  # str


def apply_overrides() -> None:
    """Read settings.json and mutate the config singleton. Called at startup."""
    overrides = load_overrides()
    for key, raw in overrides.items():
        spec = _BY_KEY.get(key)
        if spec is None or spec.tier == "env":
            continue  # unknown or never-overridable key — ignore defensively
        try:
            setattr(config, key, _coerce(spec, raw))
        except (ValueError, TypeError):
            continue


def _record_change(key: str, value, actor: str) -> None:
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "actor": actor, "key": key, "value": value,
    }
    p = _log_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        new = not p.exists()
        with open(p, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        if new:
            os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def set_value(key: str, raw, actor: str = "ui") -> object:
    """Validate, apply live to config, and persist. Only 'hot' keys are allowed.
    Returns the applied typed value. Raises ValueError/KeyError on a bad key."""
    spec = EDITABLE.get(key)
    if spec is None:
        raise KeyError(f"{key!r} is not a web-editable setting")
    value = _coerce(spec, raw)
    with _lock:
        setattr(config, key, value)                 # live apply
        overrides = load_overrides()
        if value == _BASELINE.get(key):
            overrides.pop(key, None)                 # back to baseline → drop overlay
        else:
            overrides[key] = value
        _save_overrides(overrides)
    _record_change(key, value, actor)
    return value


def source_of(key: str) -> str:
    """Where the current value comes from: GUI override / env / default."""
    if key in load_overrides():
        return "override"
    spec = _BY_KEY.get(key)
    if spec and os.environ.get(spec.env) is not None:
        return "env"
    return "default"


def view() -> list[dict]:
    """A render-ready snapshot of every known setting for the settings page."""
    overrides = load_overrides()
    out = []
    for s in SPEC:
        val = getattr(config, s.key, None)
        if s.type != "bool" and hasattr(val, "__fspath__"):
            val = str(val)
        display = val
        if s.secret:
            display = "•••• (set)" if val else "(not set)"
        src = ("override" if s.key in overrides
               else "env" if os.environ.get(s.env) is not None else "default")
        out.append({
            "key": s.key, "env": s.env, "type": s.type, "tier": s.tier,
            "group": s.group, "label": s.label, "help": s.help,
            "choices": s.choices, "value": val, "display": display,
            "source": src, "reduces": s.reduces, "secret": s.secret,
        })
    return out
