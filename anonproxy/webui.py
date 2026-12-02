"""
Live web dashboard (read-only) for watching the proxy work in real time.

Routes (registered by main before the upstream catch-all):
  GET /ui         — the HTML page
  GET /ui/events  — Server-Sent Events stream of catches + request pings
  GET /ui/stats   — JSON snapshot (used for the initial render)

Originals are masked unless ANONPROXY_UI_SHOW_ORIGINALS=true, so this endpoint is
not a full de-anonymization oracle by default.
"""
import asyncio
import html
import json

from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from . import events
from .config import config


def _mask(value: str) -> str:
    if config.UI_SHOW_ORIGINALS:
        return value
    n = len(value)
    if n <= 4:
        return value[0] + "…"
    keep = 2 if n <= 10 else 3
    return f"{value[:keep]}…{value[-2:]} ({n})"


def _serialize(e: dict) -> dict:
    if e.get("kind") == "catch":
        return {
            "id": e["id"], "kind": "catch", "ts": e["ts"], "source": e["source"],
            "type": e["type"], "original": _mask(e["original"]), "surrogate": e["surrogate"],
        }
    return e


async def events_stream(request: Request) -> StreamingResponse:
    try:
        after = int(request.headers.get("last-event-id")
                    or request.query_params.get("after") or 0)
    except ValueError:
        after = 0

    async def gen():
        last = after
        # Replay recent buffer first so a fresh tab isn't empty.
        for e in events.since(last):
            last = e["id"]
            yield f"id: {e['id']}\ndata: {json.dumps(_serialize(e))}\n\n"
        while True:
            if await request.is_disconnected():
                break
            for e in events.since(last):
                last = e["id"]
                yield f"id: {e['id']}\ndata: {json.dumps(_serialize(e))}\n\n"
            yield ": keepalive\n\n"
            await asyncio.sleep(1)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


def stats_json() -> JSONResponse:
    snap = events.snapshot()
    snap["recent"] = [_serialize(e) for e in snap["recent"]]
    snap["show_originals"] = config.UI_SHOW_ORIGINALS
    snap["verbose"] = config.UI_VERBOSE
    snap["context"] = config.CONTEXT_ID
    return JSONResponse(snap)


def page() -> HTMLResponse:
    return HTMLResponse(_PAGE)


# ── Settings page (/ui/settings) ──────────────────────────────────────────────

_SRC_BADGE = {
    "override": ('GUI', '#6ea8fe', 'set in the dashboard — overrides .env'),
    "env": ('env', '#f6c177', 'set via environment variable'),
    "default": ('default', '#8b97a7', 'built-in default'),
}


def _field(s: dict, can_write: bool) -> str:
    e = html.escape
    editable = s["tier"] == "hot" and can_write
    name, key = e(s["key"]), s["key"]
    badge_txt, badge_col, badge_title = _SRC_BADGE[s["source"]]
    disabled = "" if editable else "disabled"

    if s["tier"] == "hot":
        ctrl_note = ""
    elif s["tier"] == "restart":
        ctrl_note = ('<span class="tag restart">env only · changing needs a restart</span>')
    else:  # env
        ctrl_note = '<span class="tag envonly">env only — not web-editable</span>'

    # the control
    if s["secret"]:
        control = f'<code class="val">{e(str(s["display"]))}</code>'
    elif s["type"] == "bool":
        checked = "checked" if s["value"] else ""
        control = (f'<label class="sw"><input type="checkbox" name="{name}" '
                   f'{checked} {disabled}><span></span></label>')
    elif s["type"] == "choice":
        opts = "".join(
            f'<option value="{e(c)}" {"selected" if str(s["value"]) == c else ""}>{e(c)}</option>'
            for c in (s["choices"] or []))
        control = f'<select name="{name}" {disabled}>{opts}</select>'
    elif s["type"] == "int":
        control = (f'<input type="number" name="{name}" value="{e(str(s["value"]))}" {disabled}>')
    else:
        control = (f'<input type="text" name="{name}" value="{e(str(s["value"]))}" {disabled}>')

    warn = ' <span class="reduce">reduces protection</span>' if s["reduces"] else ""
    return (
        f'<div class="field">'
        f'  <div class="fmeta"><div class="flabel">{e(s["label"])}{warn}</div>'
        f'    <div class="fhelp">{e(s["help"])}</div>'
        f'    <div class="fsub"><code>{e(s["env"])}</code> '
        f'      <span class="badge" style="color:{badge_col};border-color:{badge_col}66" '
        f'            title="{e(badge_title)}">{badge_txt}</span> {ctrl_note}</div>'
        f'  </div>'
        f'  <div class="fctrl">{control}</div>'
        f'</div>')


def settings_page(view: list[dict], users: list[str], can_write: bool,
                  saved=None, err=None) -> HTMLResponse:
    e = html.escape
    groups: dict[str, list[dict]] = {}
    for s in view:
        groups.setdefault(s["group"], []).append(s)

    # flash
    flash = ""
    if saved == "users":
        flash = '<div class="flash ok">Saved — user list updated.</div>'
    elif saved is not None and str(saved).isdigit():
        n = int(saved)
        flash = f'<div class="flash ok">Saved {n} setting{"s" if n != 1 else ""}.</div>'
    if err:
        flash += f'<div class="flash bad">{e(str(err))}</div>'

    # the editable (hot) form fields are grouped; restart+env groups render outside
    hot_html, ro_html = [], []
    for g, items in groups.items():
        block = f'<h2>{e(g)}</h2>' + "".join(_field(s, can_write) for s in items)
        if any(i["tier"] == "hot" for i in items):
            hot_html.append(block)
        else:
            ro_html.append(block)

    if not can_write:
        banner = ('<div class="notice">Read-only. Create a dashboard admin on the proxy '
                  'host to edit settings from the web:<br><code>python -m anonproxy.uiauth '
                  'add &lt;name&gt;</code><br>The first admin must be made on the host (the '
                  'agent shares loopback), after which you manage the rest here.</div>')
        users_html = banner
        save_btn = ""
    else:
        rows = "".join(
            f'<li><span>{e(u)}</span>'
            f'<form method="post" action="settings/users" onsubmit="return confirm(\'Remove {e(u)}?\')">'
            f'<input type="hidden" name="action" value="remove">'
            f'<input type="hidden" name="user" value="{e(u)}">'
            f'<button class="rm">remove</button></form></li>'
            for u in users)
        users_html = (
            f'<ul class="users">{rows or "<li><em>no viewers</em></li>"}</ul>'
            '<form method="post" action="settings/users" class="adduser">'
            '<input type="hidden" name="action" value="add">'
            '<input type="text" name="user" placeholder="username" autocomplete="off">'
            '<input type="password" name="password" placeholder="password (min 8)" autocomplete="new-password">'
            '<button>add / update</button></form>')
        save_btn = '<button class="save" type="submit" form="hotform">Save settings</button>'

    html_doc = _SETTINGS_TMPL.format(
        flash=flash,
        hot="".join(hot_html),
        readonly="".join(ro_html),
        users=users_html,
        save_btn=save_btn,
    )
    return HTMLResponse(html_doc)


_SETTINGS_TMPL = r"""<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>llm-anon-proxy — settings</title>
<style>
  :root{{--bg:#0b0f17;--panel:#121826;--line:#1e2838;--txt:#e6edf3;--muted:#8b97a7;--accent:#6ea8fe;--ok:#3fb950;--bad:#f85149;}}
  *{{box-sizing:border-box}}
  body{{margin:0;font:13px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--bg);color:var(--txt)}}
  a{{color:var(--accent);text-decoration:none}}
  header{{position:sticky;top:0;background:linear-gradient(180deg,#0d1320,#0b0f17);border-bottom:1px solid var(--line);padding:12px 16px;z-index:5;display:flex;align-items:center;gap:14px}}
  header .t{{font-weight:700;letter-spacing:.5px}} header .t b{{color:var(--accent)}}
  main{{max-width:900px;margin:0 auto;padding:16px}}
  h2{{margin:26px 0 8px;font-size:12px;text-transform:uppercase;letter-spacing:1px;color:var(--accent);border-bottom:1px solid var(--line);padding-bottom:5px}}
  .field{{display:grid;grid-template-columns:1fr 160px;gap:14px;align-items:start;padding:10px 0;border-bottom:1px solid #141b28}}
  .flabel{{font-weight:700}}
  .fhelp{{color:var(--muted);font-size:12px;margin-top:2px}}
  .fsub{{margin-top:5px;display:flex;flex-wrap:wrap;gap:8px;align-items:center}}
  .fsub code{{color:#9db3d0;font-size:11px}}
  .fctrl{{text-align:right}}
  input[type=text],input[type=number],input[type=password],select{{background:#0e1522;color:var(--txt);border:1px solid var(--line);border-radius:6px;padding:6px 8px;width:100%;font:inherit}}
  input:disabled,select:disabled{{opacity:.55}}
  .badge{{font-size:10px;border:1px solid;border-radius:10px;padding:1px 7px;text-transform:uppercase;letter-spacing:.4px}}
  .tag{{font-size:10px;border-radius:10px;padding:1px 7px}}
  .tag.restart{{color:#f6c177;border:1px solid #f6c17766}}
  .tag.envonly{{color:#f392d0;border:1px solid #f392d066}}
  .reduce{{color:var(--bad);font-size:10px;border:1px solid #f8514966;border-radius:10px;padding:1px 7px;margin-left:6px;text-transform:uppercase}}
  .val{{color:var(--muted)}}
  .sw{{display:inline-block;position:relative;width:42px;height:22px}}
  .sw input{{display:none}}
  .sw span{{position:absolute;inset:0;background:#28324a;border-radius:22px;transition:.15s;cursor:pointer}}
  .sw span:before{{content:"";position:absolute;width:16px;height:16px;left:3px;top:3px;background:#fff;border-radius:50%;transition:.15s}}
  .sw input:checked+span{{background:var(--accent)}}
  .sw input:checked+span:before{{transform:translateX(20px)}}
  .sw input:disabled+span{{opacity:.5;cursor:not-allowed}}
  .save{{position:fixed;bottom:18px;right:18px;background:var(--accent);color:#06101f;border:0;border-radius:8px;padding:11px 18px;font:700 13px ui-monospace;cursor:pointer;box-shadow:0 4px 18px #0008}}
  .flash{{padding:9px 12px;border-radius:8px;margin:6px 0}}
  .flash.ok{{background:#10311b;color:#7ee29a;border:1px solid #1f5c35}}
  .flash.bad{{background:#3a1d1d;color:#ffb4a9;border:1px solid #5a2a2a}}
  .notice{{background:#15223a;border:1px solid #27406b;color:#bcd0f0;padding:12px;border-radius:8px;line-height:1.7}}
  .notice code{{background:#0e1522;padding:2px 6px;border-radius:5px;color:#9ad}}
  .users{{list-style:none;padding:0;margin:0 0 10px}}
  .users li{{display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid #141b28}}
  .users form{{margin:0}}
  .rm{{background:none;border:1px solid #5a2a2a;color:#ffb4a9;border-radius:6px;padding:3px 10px;cursor:pointer}}
  .adduser{{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}}
  .adduser input{{flex:1;min-width:140px}}
  .adduser button,.card button{{background:#1b2740;color:var(--txt);border:1px solid var(--line);border-radius:6px;padding:7px 12px;cursor:pointer}}
  .card{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px;margin:22px 0}}
  .card h2{{margin-top:0;border:0}}
  .lead{{color:var(--muted);margin:4px 0 0}}
</style></head>
<body>
<header><span class="t"><b>llm-anon-proxy</b> — settings</span><a href="../ui">← live dashboard</a></header>
<main>
  <p class="lead">Changes are written to <code>data/settings.json</code> (0600, next to the vault) and
  override <code>.env</code>. Most apply on the next request — no restart. Delete that file to return to pure env.</p>
  {flash}
  <form id="hotform" method="post" action="settings">
  {hot}
  </form>
  {readonly}
  <div class="card"><h2>Dashboard users</h2>
    <p class="lead">Viewers log in with HTTP Basic auth. Any user here can also edit these settings.
    Pair with TLS off-loopback (Basic over plain HTTP is reversible).</p>
    {users}
  </div>
</main>
{save_btn}
</body></html>
"""


_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>llm-anon-proxy — live</title>
<style>
  :root{
    --bg:#0b0f17; --panel:#121826; --line:#1e2838; --txt:#e6edf3; --muted:#8b97a7;
    --orig:#f6c177; --surr:#7fd4a1; --accent:#6ea8fe;
  }
  *{box-sizing:border-box}
  body{margin:0;font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
       background:var(--bg);color:var(--txt)}
  header{position:sticky;top:0;background:linear-gradient(180deg,#0d1320,#0b0f17);
         border-bottom:1px solid var(--line);padding:10px 16px;z-index:5}
  .title{font-weight:700;letter-spacing:.5px}
  .title b{color:var(--accent)}
  .dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;
       background:#f85149;vertical-align:middle}
  .dot.live{background:#3fb950;box-shadow:0 0 8px #3fb950}
  .sub{color:var(--muted);font-size:12px;margin-top:3px}
  .chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
  .chip{padding:2px 8px;border:1px solid var(--line);border-radius:12px;font-size:11px;
        background:#0e1522}
  .chip b{font-weight:700}
  main{padding:8px 0 40px}
  .row{display:grid;grid-template-columns:72px 92px 110px 1fr 16px 1fr;gap:10px;
       align-items:baseline;padding:4px 16px;border-bottom:1px solid #141b28}
  .row:hover{background:#0e1522}
  .row.req{grid-template-columns:72px 1fr;color:var(--muted);font-style:italic;
           background:#0a0e16}
  .ts{color:#5a6778}
  .src{color:#9db3d0;font-size:11px;text-transform:uppercase;letter-spacing:.3px}
  .type{font-weight:700;font-size:11px;padding:1px 7px;border-radius:5px;
        display:inline-block;text-align:center;white-space:nowrap}
  .orig{color:var(--orig);word-break:break-all}
  .arrow{color:#48566a}
  .surr{color:var(--surr);word-break:break-all}
  .empty{color:var(--muted);text-align:center;padding:40px}
  .banner{background:#3a1d1d;color:#ffb4a9;border-bottom:1px solid #5a2a2a;
          padding:6px 16px;font-size:12px}
  footer{position:fixed;bottom:0;left:0;right:0;background:#0b0f17;
         border-top:1px solid var(--line);padding:6px 16px;font-size:11px;color:var(--muted)}
  label{cursor:pointer}
</style>
</head>
<body>
<header>
  <div class="title"><span id="dot" class="dot"></span><b>llm-anon-proxy</b> — Claude Code More Anonymous! · live activity</div>
  <div class="sub">context <span id="ctx">…</span> · <span id="reqs">0</span> requests ·
       <span id="total">0</span> values caught · <span id="notices" style="color:#ff6b6b"></span><label><input type="checkbox" id="auto" checked> follow</label> · <a href="ui/settings" style="color:var(--accent);text-decoration:none">⚙ settings</a></div>
  <div class="chips" id="chips"></div>
</header>
<div id="banner"></div>
<main id="log"><div class="empty" id="empty">waiting for traffic… run Claude Code through the proxy</div></main>
<footer><b style="color:#7fd4a1">anonymized</b> = values hidden in the outgoing request · <b style="color:#f6c177">restored</b> = surrogates turned back to real values in the reply · green column = what left the machine · originals are <span id="maskmode">masked</span><span id="verbose"></span> · /ui</footer>
<script>
const log=document.getElementById('log'), chipsEl=document.getElementById('chips');
const dot=document.getElementById('dot'), auto=document.getElementById('auto');
const COLORS={IP_ADDRESS:'#f98181',CIDR:'#f98181',DOMAIN:'#f6a560',HOSTNAME:'#ffd479',
  EMAIL:'#79d0ff',USERNAME:'#79d0ff',PERSON:'#f392d0',ORGANIZATION:'#c58bf2',
  KEYWORD:'#b6e36b',CREDENTIAL:'#ff6b6b',TOKEN:'#ff8f6b',HASH:'#ffb36b',PATH:'#6be3c0',
  PESEL:'#f392d0',NIP:'#f392d0',REGON:'#f392d0',
  MAC_ADDRESS:'#f6a560',URL:'#79a9ff',ENCODED_B64:'#9aa5ff',ENCODED_B32:'#9aa5ff',
  ENCODED_HEX:'#9aa5ff',URL_ENCODED:'#9aa5ff',JSON_ESCAPED:'#9aa5ff',OTHER:'#9aa'};
const stats={}; let reqs=0, total=0, notices=0, empty=document.getElementById('empty');
function color(t){return COLORS[t]||'#9aa'}
function fmtTs(s){const d=new Date(s*1000);return d.toLocaleTimeString([], {hour12:false})}
function renderChips(){chipsEl.innerHTML=Object.entries(stats).sort((a,b)=>b[1]-a[1])
  .map(([t,n])=>`<span class="chip" style="border-color:${color(t)}55">
     <b style="color:${color(t)}">${t.toLowerCase()}</b> ${n}</span>`).join('');
  document.getElementById('total').textContent=total;
  document.getElementById('reqs').textContent=reqs;
  document.getElementById('notices').textContent=notices?('⚠ '+notices+' un-anonymized · '):'';}
function trim(){while(log.children.length>600)log.removeChild(log.firstChild);}
const _seen=new Set();
function add(e){
  if(e&&e.id!=null){if(_seen.has(e.id))return;_seen.add(e.id);}  // dedup snapshot vs stream replay
  if(empty){empty.remove();empty=null;}
  const div=document.createElement('div');
  if(e.kind==='request'){
    div.className='row req';
    const a=e.anon||0, an=e.anon_new||0, r=e.restored||0;
    div.innerHTML=`<span class="ts">${fmtTs(e.ts)}</span>
      <span title="anonymized = values hidden in the request sent upstream (new = first seen this session); restored = surrogates turned back into real values in the reply">↳ ${escapeHtml(e.model||'?')} · <b style="color:#7fd4a1">anonymized ${a}</b> (${an} new) · <b style="color:#f6c177">restored ${r}</b></span>`;
    reqs++;
  }else if(e.kind==='notice'){
    div.className='row';
    div.innerHTML=`<span class="ts">${fmtTs(e.ts)}</span>
      <span class="type" style="background:#ff6b6b22;color:#ff6b6b;border:1px solid #ff6b6b55">UNANON</span>
      <span class="orig" style="color:#ff9f9f">⚠ ${escapeHtml(e.message)} ${e.detail?('['+escapeHtml(e.detail)+']'):''}</span>`;
    notices++;
  }else{
    const c=color(e.type);
    div.className='row';
    div.innerHTML=`<span class="ts">${fmtTs(e.ts)}</span>
      <span class="src">${e.source}</span>
      <span class="type" style="background:${c}22;color:${c};border:1px solid ${c}55">${e.type}</span>
      <span class="orig">${escapeHtml(e.original)}</span>
      <span class="arrow">→</span>
      <span class="surr">${escapeHtml(e.surrogate)}</span>`;
    stats[e.type]=(stats[e.type]||0)+1; total++;
  }
  log.appendChild(div); trim(); renderChips();
  if(auto.checked) window.scrollTo(0,document.body.scrollHeight);
}
function escapeHtml(s){return (s||'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
fetch('ui/stats').then(r=>r.json()).then(s=>{
  document.getElementById('ctx').textContent=s.context;
  if(s.show_originals){document.getElementById('maskmode').textContent='shown (real values)';
    document.getElementById('banner').className='banner';
    document.getElementById('banner').textContent='⚠ UI_SHOW_ORIGINALS is on — this page shows real values over HTTP.';}
  if(s.verbose){document.getElementById('verbose').textContent=' · verbose: catches re-shown every request';}
  (s.recent||[]).forEach(add);
  startStream(s.last_id||0);
}).catch(()=>startStream(0));
function startStream(after){
  const es=new EventSource('ui/events?after='+after);
  es.onopen=()=>dot.classList.add('live');
  es.onerror=()=>dot.classList.remove('live');
  es.onmessage=ev=>{try{add(JSON.parse(ev.data));}catch(e){}};
}
</script>
</body>
</html>
"""
