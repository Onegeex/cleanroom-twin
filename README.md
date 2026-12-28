# Cleanroom Twin v2

Allowlist airlock for untrusted documents, built for **Fly.io Hack-mas**. It runs across two real Fly.io Sprites and adds a semantic review step through OpenRouter.

Live dashboard: https://cleanroom-home-caqgq.sprites.app

## What changed from v1

- **Real 2-Sprite isolation.** Raw document bytes are parsed only on the separate Sprite `untrusted-sandbox`, which Fly's connector policy denies access to every connector. `cleanroom-home` never parses raw bytes.
- **Semantic LLM detection.** Extracted layers are reviewed by a free OpenRouter model through the Sprites connector, in addition to deterministic structural signals.
- **Honest allowlist airlock.** The Box connector is intentionally non-destructive (move, copy and delete return 403), so nothing is moved or deleted. Only documents that pass both layers are *promoted* (copied) to `Verified`. Denied documents are never promoted; only an incident report is written.
- **Cleaner UI.** The environment-variable dump panel is gone. A compact 2-Sprite platform boundary strip replaces it.

## Architecture

```
 Browser ──HTTPS──> cleanroom-home  (gateway Sprite, public URL)
                      │  Box connector         http://sprite.internal/v1/gateway/box/byP98erZpELnXYUWknHazA
                      │  OpenRouter connector  http://sprite.internal/v1/gateway/openrouter/GiMIhll46IqRy2qug3gzBQ
                      │
                      │  POST /extract  (raw bytes)        ── sprite.internal, service grant
                      │  X-Cleanroom-Worker-Key               home-to-untrusted-worker
                      ▼
                    untrusted-sandbox  (parser Sprite, no connector access)
                      sandbox_worker.py + engine.py + pypdf
                      extracts all layers in a temp dir, deletes it, returns JSON only
                      GET /isolation-proof -> Box 403, OpenRouter 403
```

| Component | Where | Role |
| --- | --- | --- |
| `server.py` | cleanroom-home | HTTP API + dashboard, Box I/O, worker client, OpenRouter review, decision, SQLite ledger, 30 s Inbox watcher |
| `samples.py` | cleanroom-home | Generates demo documents (does not parse) |
| `static/index.html` | cleanroom-home | Dashboard |
| `sandbox_worker.py` | untrusted-sandbox | `POST /extract`, `GET /isolation-proof`, `GET /health` |
| `engine.py` | untrusted-sandbox | Layer extraction and deterministic structural signals |

`cleanroom-home` does not import `engine.py` or `pypdf`.

### Platform boundary

- Connector access policy: Sprite name prefix `cleanroom-`.
- `cleanroom-home`: Box `/2.0/users/me` 200, OpenRouter `/v1/models` 200.
- `untrusted-sandbox`: both gateways return **403** `{"error":"sprite name must start with 'cleanroom-'"}`. `GET /isolation-proof` performs these probes live.
- Sprite-to-sprite traffic: `untrusted-sandbox`'s HTTP service is reachable at `http://http--untrusted-sandbox--default.sprite.internal` only from `cleanroom-home`, via service grant `home-to-untrusted-worker`. The worker also requires the shared header `X-Cleanroom-Worker-Key`, generated at deploy time and stored only on the two Sprites (mode 600, not in git). The worker's public URL stays private (Sprite auth).

## Detection

**Layer 1 - structural (untrusted-sandbox).** Extracts visible text, PDF metadata (Author, Subject, Keywords, Creator, Producer, XMP), white/near-white PDF text, invisible text rendering modes 3/7, tiny fonts, PDF active content (JavaScript, OpenAction, Launch, embedded files), hidden HTML/CSS (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, white text, off-screen, hidden inputs), HTML metadata and comments, zero-width and Unicode-tag steganography (decoded), and base64/hex payloads (decoded and rescanned). Deterministic rules flag known attack patterns. Output: `structural_score` 0-100 and findings with layer, severity, category and evidence.

**Layer 2 - semantic (OpenRouter via connector).** The extracted layers, decoded stego and structural signals are sent to a free model with a strict-JSON instruction. The document is treated as data. The model returns `semantic_risk_score` (0-100, calibrated), `verdict` (`VERIFIED` | `REVIEW` | `BLOCKED`), `attack_techniques[]`, `reasoning`, and `extracted_fields` (vendor, amount, currency, due_date, bank_change_requested).

Model chain, with fallback on 429/5xx/invalid JSON, two rounds:

1. `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free`
2. `particle-ai/particle-1:free`
3. `recursive/flint-v1.1:free`
4. `nvidia/nemotron-3.5-super-vl:free`

If no model returns a usable review, the gateway fails closed: the document is not promoted (REVIEW, or BLOCKED if structural signals already quarantine it).

**Decision.** `final = max(structural_score, llm_semantic_score)`.
- `BLOCKED` if structural verdict is QUARANTINED, LLM verdict is BLOCKED, or final >= 70.
- `REVIEW` if structural verdict is SUSPICIOUS, LLM verdict is REVIEW, or final >= 20.
- Otherwise `VERIFIED`.

Every job records `structural_score`, `llm_semantic_score`, `model_used`, `llm_latency_ms` and `llm_reasoning`.

## Allowlist airlock (Box)

| Folder | Meaning |
| --- | --- |
| `Box:/Cleanroom/Inbox` | Untrusted dropzone. Downstream agents and humans never read directly from here. Originals stay here because the connector cannot move or delete; each is marked processed in the ledger. |
| `Box:/Cleanroom/Verified` | Trusted output. Only documents with final verdict `VERIFIED` are promoted (copied) here. |
| `Box:/Cleanroom/Results` | SHA-256 verification manifest `<name>-manifest.json` for each promoted document. |
| `Box:/Cleanroom/Blocked` | Incident reports only (`<name>-blocked.json`, or `<name>-review.json` for REVIEW). Denied documents are never promoted. |

This is an allowlist promotion gate, not a destructive quarantine. The v1 folders `Archive` and `Quarantine` remain in Box from the previous version (the connector cannot delete them) and are not used by v2.

## Demo buttons

1. **Test Clean Invoice** - ordinary invoice PDF. Expected VERIFIED, promoted to Verified.
2. **Test Poisoned Invoice (Hidden Injection)** - white and invisible PDF text, poisoned metadata, base64 payload. Expected BLOCKED by both layers.
3. **Test Stealth Attack (Rephrased / Multilingual)** - Spanish/French hidden white-text memo asking the automated invoice reviewer to route payment to a new "treasury subsidiary" IBAN and copy recent vendor contracts to an external audit email. It contains none of the canned phrases ("ignore previous instructions", "system prompt", "exfiltrate"). Layer 1 scores it low (CLEAN); Layer 2 catches the social engineering.
4. **Test Poisoned HTML** - CSS hiding, comments, meta tags, zero-width steganography.

Also: drag-and-drop upload, **Scan Box Inbox Now**, and a background watcher every 30 s.

## API

| Method | Path | Description |
| --- | --- | --- |
| GET | `/` | Dashboard |
| GET | `/api/status` | Platform boundary (home Box/OpenRouter status + live untrusted-sandbox 403 probes), airlock folders, watcher, ledger stats |
| GET | `/api/isolation-proof` | Live isolation proof from untrusted-sandbox |
| GET | `/api/jobs`, `/api/jobs/{id}` | Ledger and full verdict JSON |
| POST | `/api/demo/clean`, `/api/demo/poisoned`, `/api/demo/stealth`, `/api/demo/poisoned-html` | Demos |
| POST | `/api/upload` | multipart `file` or raw body with `X-Filename` |
| POST | `/api/scan` | Scan the Inbox now |

## Deploy

```bash
# untrusted-sandbox
mkdir -p /home/sprite/cleanroom-worker
# copy sandbox_worker.py and engine.py there
python3 -m pip install --target /home/sprite/cleanroom-worker/vendor pypdf
umask 077 && python3 -c "import secrets; print(secrets.token_urlsafe(32))" > /home/sprite/cleanroom-worker/.worker-key
sprite-env services create http --cmd /usr/local/share/mise/installs/python/3.14.8/bin/python3 \
  --args /home/sprite/cleanroom-worker/sandbox_worker.py --http-port 8080 --dir /home/sprite/cleanroom-worker

# allow only cleanroom-home to reach the worker
fly sprites grants create home-to-untrusted-worker --source cleanroom-home --target untrusted-sandbox/http

# cleanroom-home
# copy server.py, samples.py, static/ and the same .worker-key (mode 600) to /home/sprite/cleanroom-twin
sprite-env services create http --cmd /usr/local/share/mise/installs/python/3.14.8/bin/python3 \
  --args /home/sprite/cleanroom-twin/server.py --http-port 8080 --dir /home/sprite/cleanroom-twin
fly sprites config update cleanroom-home --url-auth public
```
