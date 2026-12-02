# proof-proxy

A tiny **capture-and-forward** proxy for *demonstrating* what llm-anon-proxy
actually sends to Anthropic. Put it in the middle of the chain:

```
Claude Code  ->  llm-anon-proxy  ->  proof-proxy  ->  api.anthropic.com
                 (anonymizes)        (dumps to a file,
                                      then forwards)
```

Every request that passes through is written to a human-readable file under
`captures/`, then forwarded on to the real API so the session still works live.
Open a capture file in your presentation and show the audience exactly what
reached "Anthropic" — with llm-anon-proxy in front, that is the **anonymized**
payload: surrogates like `bqfkoc-cnmom.example`, never your real hostnames.

It is one self-contained Python file, standard library only — no pip install,
no nginx/lua. Run it with `python3 proof_proxy.py`.

## The trick

llm-anon-proxy already has a setting for where it sends traffic:
**`ANONPROXY_UPSTREAM`** (default `https://api.anthropic.com`). Point that at
proof-proxy instead, and proof-proxy forwards to the real API. Nothing else in
your setup changes.

## Run it — native (simplest, recommended for a demo)

Two terminals on the same machine:

```bash
# 1) start proof-proxy (listens on 127.0.0.1:8899, forwards to Anthropic)
python3 proof-proxy/proof_proxy.py

# 2) run llm-anon-proxy as usual, but send its upstream through proof-proxy
ANONPROXY_UPSTREAM=http://127.0.0.1:8899 python -m anonproxy
```

Point Claude Code at llm-anon-proxy as always
(`ANTHROPIC_BASE_URL=http://127.0.0.1:8787`), use it, then:

```bash
ls proof-proxy/captures/           # one file per request
cat proof-proxy/captures/*.txt     # scroll: the body is what Anthropic received
```

## Run it — Docker (llm-anon-proxy in a container)

A container can't reach the host's `127.0.0.1`, so run proof-proxy as a service
on the same Compose network. This repo ships an override that adds it **and**
repoints the proxy's upstream:

```bash
# from the repo root
docker compose -f docker-compose.yml -f proof-proxy/docker-compose.proof.yml up -d --build
```

Captures land in `proof-proxy/captures/` on the host. Stop with the same two
`-f` files and `down`.

## What to show in the presentation

1. Open a capture and read the `request body` section — that is the literal bytes
   that left the machine for Anthropic.
2. Compare a value there (e.g. `bqfkoc-cnmom.example`) with your real dictionary
   entry (e.g. `acme-prod-db.internal`). The real one is **not** in the file.
3. One-line check that a given real value never reached upstream:

   ```bash
   grep -r 'acme-prod-db.internal' proof-proxy/captures/ && echo LEAK || echo "clean — never sent"
   ```

Optional "before" contrast: point Claude Code **directly** at proof-proxy
(`ANTHROPIC_BASE_URL=http://127.0.0.1:8899`, skipping llm-anon-proxy) and you'll
see your real values in the captures — the difference is the whole point. Treat
those dumps as sensitive and delete them afterwards.

## Options (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `PROOF_HOST` | `127.0.0.1` | listen address (the Docker image sets `0.0.0.0`) |
| `PROOF_PORT` | `8899` | listen port |
| `PROOF_UPSTREAM` | `https://api.anthropic.com` | where to forward |
| `PROOF_CAPTURE_DIR` | `./captures` | where dumps are written |
| `PROOF_CAPTURE_RESPONSE` | `true` | also dump the reply (first 1 MB) |
| `PROOF_SHOW_SECRETS` | `false` | if `true`, show the API key in dumps (default: masked) |
| `PROOF_MAX_CAPTURE_BYTES` | `1048576` | cap per body written to a dump |

## Notes & safety

* The `x-api-key` / `Authorization` headers are **masked** in the dumps by
  default — the demo is about the body, and your Anthropic key is a real secret.
* `captures/` is gitignored; dumps are never committed. They can still contain
  real data (notably in the "before" contrast above) — keep them off shared
  screens you don't control, and delete when done.
* proof-proxy is a **demonstration tool, not a security boundary**: it adds no
  anonymization of its own and should never sit in a real workflow.
