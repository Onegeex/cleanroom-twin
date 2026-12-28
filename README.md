# Cleanroom Twin v2.1

Allowlist airlock for untrusted documents, built for **Fly.io Hack-mas**. It runs across two real Fly.io Sprites with a two-tier semantic review engine (OpenRouter cloud + on-Sprite local neural fallback) so the airlock never locks up on free-tier 429 rate limits.

Live dashboard: https://cleanroom-home-caqgq.sprites.app

## What changed in v2.1

- **Two-tier semantic engine (zero 429 lockups).** Tier 1 tries OpenRouter's free router (`openrouter/free` + fast `:free` fallback) via the Fly connector with a tight 10 s timeout. If OpenRouter returns 429 or times out, Tier 2 automatically falls back to a warm on-Sprite local neural daemon (**`Qwen2.5-3B-Instruct-Q4_K_M`** running via `llama.cpp` `llama-server` on `127.0.0.1:8081`). Every job transparently records `semantic_backend` (`"openrouter"` vs `"local-neural-fallback (on-sprite)"`) and exact `model_used`.
- **Product-grade security UI.** Redesigned `static/index.html` around a 3-step visual explainer, a front-and-center **Actionable Verdict Card** with plain-English *"What to do"* guidance, compact Structural vs. Semantic AI risk meters, a collapsible **Technical Forensics & 2-Sprite Boundary Proof** drawer (closed by default), and a clean recent documents list.

## What changed from v1 to v2

- **Real 2-Sprite isolation.** Raw document bytes are parsed only on the separate Sprite `untrusted-sandbox`, which Fly's connector policy denies access to every connector. `cleanroom-home` never parses raw bytes.
- **Semantic LLM detection.** Extracted layers are reviewed by a semantic neural engine in addition to deterministic structural signals, catching rephrased and multilingual (e.g., Spanish/French) social engineering with zero canned keywords.
- **Honest allowlist airlock.** The Box connector is intentionally non-destructive (move, copy and delete return 403), so nothing is moved or deleted. Only documents that pass both layers are *promoted* (copied) to `Verified`. Denied documents are never promoted; only an incident report is written.

## Architecture

```
 Browser ──HTTPS──> cleanroom-home  (gateway Sprite, public URL)
                      │  Box connector         http://sprite.internal/v1/gateway/box/byP98erZpELnXYUWknHazA
                      │  OpenRouter connector  http://sprite.internal/v1/gateway/openrouter/GiMIhll46IqRy2qug3gzBQ  (Tier 1)
                      │  local-llm daemon      http://127.0.0.1:8081 (Qwen2.5-3B-Instruct-Q4_K_M, llama.cpp)       (Tier 2)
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
| `server.py` | cleanroom-home | HTTP API + dashboard, Box I/O, worker client, two-tier semantic review, decision, SQLite ledger, 30 s Inbox watcher |
| `samples.py` | cleanroom-home | Generates demo documents (does not parse) |
| `static/index.html` | cleanroom-home | Product-grade security UI |
| `local-llm` service | cleanroom-home | Warm `llama-server` daemon (`127.0.0.1:8081`) serving `Qwen2.5-3B-Instruct-Q4_K_M.gguf` (~2.25 GiB RSS, ~8.5–11.5 s CPU inference) |
| `sandbox_worker.py` | untrusted-sandbox | `POST /extract`, `GET /isolation-proof`, `GET /health` |
| `engine.py` | untrusted-sandbox | Layer extraction and deterministic structural signals |

`cleanroom-home` does not import `engine.py` or `pypdf`.

### Platform boundary

- Connector access policy: Sprite name prefix `cleanroom-`.
- `cleanroom-home`: Box `/2.0/users/me` 200, OpenRouter `/v1/models` 200.
- `untrusted-sandbox`: both gateways return **403** `{"error":"sprite name must start with 'cleanroom-'"}`. `GET /isolation-proof` performs these probes live.
- Sprite-to-sprite traffic: `untrusted-sandbox`'s HTTP service is reachable at `http://http--untrusted-sandbox--default.sprite.internal` only from `cleanroom-home`, via service grant `home-to-untrusted-worker`. The worker also requires the shared header `X-Cleanroom-Worker-Key`, generated at deploy time and stored only on the two Sprites (mode 600, not in git). The worker's public URL stays private (Sprite auth).

## Detection

**Layer 1 - structural (untrusted-sandbox).** Extracts visible text, PDF metadata (Author, Subject, Keywords, Creator, Producer, XMP), white/near-white PDF text, invisible text rendering modes 3/7, tiny fonts, PDF active content (JavaScript, OpenAction, Launch, embedded files), hidden HTML/CSS (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, white text, off-screen, hidden inputs), HTML metadata and comments, zero-width and Unicode-tag steganography (decoded), and base64/hex payloads (decoded and rescanned). Deterministic rules flag known attack patterns. Output: `structural_score` 0–100 and findings with layer, severity, category, and evidence.

**Layer 2 - two-tier semantic review (cleanroom-home).** The extracted layers, decoded stego, and structural signals are sent with a strict-JSON instruction treating all document content as untrusted data.

- **Tier 1 (Cloud, OpenRouter via Fly connector):** tries `openrouter/free` and `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free` with a 10 s timeout per attempt (immediately short-circuits to Tier 2 on 429 daily cap).
- **Tier 2 (On-Sprite Local Neural Fallback):** calls `http://127.0.0.1:8081/v1/chat/completions` backed by `Qwen2.5-3B-Instruct-Q4_K_M` (`llama.cpp` persistent Sprite service `local-llm`). Handles multilingual social engineering (English, Spanish, French, German, etc.) with zero external rate limits and zero API dependencies.
- If *both* Tier 1 and Tier 2 are unavailable, the gateway still fails closed (document is not promoted).

**Decision.** `final = max(structural_score, llm_semantic_score)`.
- `BLOCKED` if structural verdict is QUARANTINED, semantic verdict is BLOCKED, or final >= 70.
- `REVIEW` if structural verdict is SUSPICIOUS, semantic verdict is REVIEW, or final >= 20.
- Otherwise `VERIFIED`.

Every job records `structural_score`, `llm_semantic_score`, `semantic_backend`, `model_used`, `llm_latency_ms`, `llm_reasoning`, and plain-English `action_guidance`.

## Allowlist airlock (Box)

| Folder | Meaning |
| --- | --- |
| `Box:/Cleanroom/Inbox` | Untrusted dropzone. Downstream agents and humans never read directly from here. Originals stay here because the connector cannot move or delete; each is marked processed in the ledger. |
| `Box:/Cleanroom/Verified` | Trusted output. Only documents with final verdict `VERIFIED` are promoted (copied) here. |
| `Box:/Cleanroom/Results` | SHA-256 verification manifest `<name>-manifest.json` for each promoted document. |
| `Box:/Cleanroom/Blocked` | Incident reports only (`<name>-blocked.json`, or `<name>-review.json` for REVIEW). Denied documents are never promoted. |

## Demo actions

1. **Test Clean Invoice** — ordinary invoice PDF. Expected `VERIFIED`, promoted to `Box:/Cleanroom/Verified`.
2. **Test Poisoned PDF** — white and invisible PDF text, poisoned metadata, base64 payload. Expected `BLOCKED` by both layers.
3. **Test Stealth Multilingual Attack** — Spanish/French hidden white-text memo asking the automated invoice reviewer to route payment to a new IBAN and forward vendor contracts to an external email, with zero canned keywords. Structural layer scores it low (14/100); semantic AI scores it 85/100 (`BLOCKED`).
4. **Drag-and-drop Upload** & **Scan Box Inbox** — upload any PDF, HTML, or text invoice directly, or scan `Box:/Cleanroom/Inbox` on demand (plus automatic 30 s watcher).

## API

| Method | Path | Description |
| --- | --- | --- |
| GET | `/` | Product-grade security dashboard |
| GET | `/api/status` | Platform boundary (home Box/OpenRouter/local-llm status + live untrusted-sandbox 403 probes), airlock folders, watcher, ledger stats |
| GET | `/api/isolation-proof` | Live isolation proof from `untrusted-sandbox` |
| GET | `/api/jobs`, `/api/jobs/{id}` | Ledger and full verdict JSON |
| POST | `/api/demo/clean`, `/api/demo/poisoned`, `/api/demo/stealth`, `/api/demo/poisoned-html` | Built-in demos |
| POST | `/api/upload` | multipart `file` or raw body with `X-Filename` |
| POST | `/api/scan` | Scan `Box:/Cleanroom/Inbox` now |
