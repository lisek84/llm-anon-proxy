#!/usr/bin/env python3
"""
proof-proxy — a tiny capture-and-forward proxy for demonstrating llm-anon-proxy.

It sits BETWEEN llm-anon-proxy and the real Anthropic API:

    Claude Code  ->  llm-anon-proxy  ->  proof-proxy  ->  api.anthropic.com
                     (anonymizes)        (dumps to a file, then forwards)

Everything that passes through is written to a capture file, so you can open it
in a presentation and show exactly what reached "Anthropic" — which, when
llm-anon-proxy is in front, is the anonymized payload (surrogates, not real
values). It then forwards the request on to the real API and streams the reply
back, so the whole chain still works live.

Only the Python standard library — run it anywhere:  python3 proof_proxy.py

Config (all optional, via environment):
    PROOF_HOST                 listen host           (default 127.0.0.1)
    PROOF_PORT                 listen port           (default 8899)
    PROOF_UPSTREAM             where to forward      (default https://api.anthropic.com)
    PROOF_CAPTURE_DIR          where to write dumps  (default ./captures next to this file)
    PROOF_CAPTURE_RESPONSE     also dump the reply   (default true)
    PROOF_SHOW_SECRETS         show the API key etc. (default false — masked)
    PROOF_MAX_CAPTURE_BYTES    cap per body in dump  (default 1048576)
"""
import http.client
import http.server
import json
import os
import pathlib
import threading
from datetime import datetime
from urllib.parse import urlsplit

LISTEN_HOST = os.getenv("PROOF_HOST", "127.0.0.1")
LISTEN_PORT = int(os.getenv("PROOF_PORT", "8899"))
UPSTREAM = os.getenv("PROOF_UPSTREAM", "https://api.anthropic.com").rstrip("/")
CAP_DIR = pathlib.Path(os.getenv("PROOF_CAPTURE_DIR")
                       or (pathlib.Path(__file__).resolve().parent / "captures"))
CAP_RESP = os.getenv("PROOF_CAPTURE_RESPONSE", "true").lower() == "true"
SHOW_SECRETS = os.getenv("PROOF_SHOW_SECRETS", "false").lower() == "true"
MAX_CAP = int(os.getenv("PROOF_MAX_CAPTURE_BYTES", "1048576"))

_up = urlsplit(UPSTREAM)
UP_HTTPS = _up.scheme == "https"
UP_HOST = _up.hostname or "api.anthropic.com"
UP_PORT = _up.port or (443 if UP_HTTPS else 80)

# Headers that carry a real credential. Masked in the dump by default: the point
# of the demo is the BODY (your surrogates), and the API key is a genuine secret
# we should not splash onto a presentation screen or into a committed file.
SENSITIVE = {"x-api-key", "authorization", "proxy-authorization"}
# Hop-by-hop headers must not be forwarded verbatim.
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
       "te", "trailers", "transfer-encoding", "upgrade"}

_counter = 0
_lock = threading.Lock()


def _mask(name: str, value: str) -> str:
    if SHOW_SECRETS or name.lower() not in SENSITIVE:
        return value
    v = value.split(" ", 1)[-1] if " " in value else value   # drop "Bearer "
    tail = v[-4:] if len(v) > 8 else ""
    return f"<masked {len(v)} chars …{tail}>"


def _pretty(body: bytes) -> str:
    if not body:
        return "(empty)"
    try:
        return json.dumps(json.loads(body), indent=2, ensure_ascii=False)
    except (ValueError, UnicodeDecodeError):
        return body[:MAX_CAP].decode("utf-8", "replace")


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):   # silence the default per-request stderr line
        pass

    # Every HTTP method funnels through the one handler below.
    def do_GET(self):     self._handle()
    def do_POST(self):    self._handle()
    def do_PUT(self):     self._handle()
    def do_DELETE(self):  self._handle()
    def do_PATCH(self):   self._handle()
    def do_OPTIONS(self): self._handle()

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        req_headers = list(self.headers.items())

        status, resp_headers, resp_snippet, error = None, [], b"", None
        conn = (http.client.HTTPSConnection if UP_HTTPS
                else http.client.HTTPConnection)(UP_HOST, UP_PORT, timeout=300)
        try:
            fwd = {k: v for k, v in req_headers if k.lower() not in HOP}
            fwd["Host"] = UP_HOST
            conn.request(self.command, self.path, body=body or None, headers=fwd)
            r = conn.getresponse()
            status = r.status
            resp_headers = [(k, v) for k, v in r.getheaders()
                            if k.lower() not in HOP and k.lower() != "content-length"]
            self.send_response(status)
            for k, v in resp_headers:
                self.send_header(k, v)
            self.send_header("Connection", "close")   # stream then close (no chunked juggling)
            self.end_headers()
            got = 0
            while True:
                chunk = r.read(8192)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
                if CAP_RESP and got < MAX_CAP:
                    resp_snippet += chunk[:MAX_CAP - got]
                got += len(chunk)
        except Exception as exc:   # upstream unreachable / timeout — still capture the request
            error = repr(exc)
            try:
                self.send_response(502)
                self.send_header("Content-Type", "application/json")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(json.dumps({"type": "error", "error": {
                    "type": "proof_proxy_upstream_error", "message": str(exc)}}).encode())
            except Exception:
                pass
        finally:
            conn.close()

        self._capture(body, req_headers, status, resp_headers, resp_snippet, error)

    def _capture(self, body, req_headers, status, resp_headers, resp_snippet, error):
        global _counter
        with _lock:
            _counter += 1
            n = _counter
        ts = datetime.now()
        CAP_DIR.mkdir(parents=True, exist_ok=True)
        fname = CAP_DIR / f"{ts:%Y%m%d-%H%M%S}-{n:04d}-{self.command}.txt"

        lines = [
            f"=== proof-proxy capture #{n}  {ts:%Y-%m-%d %H:%M:%S} ===",
            f"client -> this proxy -> {UPSTREAM}",
            "",
            f"{self.command} {self.path}",
            "",
            "--- request headers (credentials masked) ---",
            *[f"{k}: {_mask(k, v)}" for k, v in req_headers],
            "",
            f"--- request body ({len(body)} bytes) — THIS is what reached the upstream ---",
            _pretty(body),
        ]
        if status is not None:
            lines += ["", f"--- upstream response: {status} ---",
                      *[f"{k}: {v}" for k, v in resp_headers]]
            if CAP_RESP:
                lines += ["", f"--- response body (first {len(resp_snippet)} bytes) ---",
                          resp_snippet.decode("utf-8", "replace")]
        if error:
            lines += ["", f"--- upstream error (request still captured) ---", error]
        try:
            fname.write_text("\n".join(lines) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"[proof-proxy] could not write capture: {exc}")

        print(f"[proof-proxy] #{n} {self.command} {self.path} -> "
              f"{status or 'ERR'}  ({len(body)} req bytes)  saved {fname.name}", flush=True)


class ThreadingServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> None:
    print("=" * 64)
    print(" proof-proxy — capture & forward (for demonstrations)")
    print(f"   listening : http://{LISTEN_HOST}:{LISTEN_PORT}")
    print(f"   forwards  : {UPSTREAM}")
    print(f"   captures  : {CAP_DIR}")
    print(f"   api key   : {'SHOWN (PROOF_SHOW_SECRETS=true)' if SHOW_SECRETS else 'masked in dumps'}")
    print("")
    print("   Point llm-anon-proxy at it:")
    print(f"     ANONPROXY_UPSTREAM=http://{LISTEN_HOST}:{LISTEN_PORT}")
    print("=" * 64, flush=True)
    ThreadingServer((LISTEN_HOST, LISTEN_PORT), Handler).serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[proof-proxy] stopped.")
