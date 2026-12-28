# Cleanroom Twin

Forensic document and prompt-injection quarantine for **Fly.io Hack-mas**, running on the Fly.io Sprite `cleanroom-home`.

Live dashboard: https://cleanroom-home-caqgq.sprites.app

Cleanroom Twin watches a Box workspace, inspects every incoming document (PDF, HTML, Markdown, TXT, CSV, JSON) for hidden prompt injections and payment-redirection attacks, writes a strict JSON verdict back to Box, and files a copy of the document into Archive or Quarantine. It does all of this **without holding any Box credential**.

## Architecture

```
 Browser ──HTTPS──> Sprite URL ──> http service (:8080, server.py, stdlib Python)
                                      │
          ┌───────────────────────────┼──────────────────────────────┐
          │ Box connector gateway     │ per-job ephemeral sandbox    │ SQLite audit ledger
          │ sprite.internal/v1/       │ engine.py as nobody inside   │ data/ledger.sqlite
          │ gateway/box/<connector>   │ net/pid/mnt/ipc/uts ns       │
          └───────────────────────────┴──────────────────────────────┘
                                      │
                    Box:/Cleanroom/{Inbox, Archive, Quarantine, Results}
```

| File | Purpose |
| --- | --- |
| `server.py` | HTTP server, JSON API, Box client, workspace init, background Inbox watcher (30 s), SQLite ledger |
| `engine.py` | Multi-layer forensic engine (runs inside the sandbox) |
| `sandbox.py` | Builds the per-job Linux namespace sandbox and collects the isolation proof |
| `sandbox_probe.py` | Sandbox self-test shown on the dashboard |
| `samples.py` | Deterministic demo invoices (clean PDF, poisoned PDF, poisoned HTML) |
| `static/index.html` | Dark security-console dashboard |
| `vendor/` | Vendored `pypdf` (readable by the unprivileged sandbox user) |

## Zero-secret Box access

The Sprite never sees a Box token. Every Box call goes to the Sprites connector gateway:

```
BOX_GATEWAY=http://sprite.internal/v1/gateway/box/byP98erZpELnXYUWknHazA
curl "$BOX_GATEWAY/2.0/users/me"
curl "$BOX_GATEWAY/2.0/folders/0/items"
curl --fail "$BOX_GATEWAY/upload/files/content" \
  -F 'attributes={"name":"document.pdf","parent":{"id":"0"}}' \
  -F "file=@document.pdf"
```

The connector's access policy is the Sprite name prefix `cleanroom-`. The gateway attaches the credential; requests carry no `Authorization` header.

What the gateway supports (tested live):

| Operation | Result |
| --- | --- |
| Read user, list folders, download content | works |
| Create folder (`POST /2.0/folders`) | 201 |
| Upload (`POST /upload/files/content`) | 201 |
| New version (`POST /upload/files/{id}/content`) | 201 |
| Move (`PUT /2.0/files/{id}`), copy, delete | **403 "endpoint is not supported by the Box connector"** |

Because move/delete are unavailable, "filing" works like this: the original stays in `Inbox` and is recorded as processed in the ledger (so the watcher never re-scans it), and a byte-identical copy (SHA-1 verified) is uploaded to `Archive` (CLEAN) or `Quarantine` (SUSPICIOUS / QUARANTINED). The verdict JSON goes to `Results/<name>-verdict.json`. If a name already exists, a new version is uploaded.

On startup the service creates or finds `Box:/Cleanroom` and its four subfolders.

## Forensic layers

- **visible_text**: rendered text.
- **pdf_metadata**: Info dictionary (Author, Subject, Keywords, Creator, Producer, Title) and XMP.
- **pdf_hidden_text**: content-stream parsing that tracks fill colour (white / near-white), text rendering mode 3 (invisible) and 7, and tiny font sizes.
- **pdf_active**: JavaScript, OpenAction/AA, Launch, embedded files, annotation contents, data after `%%EOF`.
- **html_hidden**: `display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, white text, off-screen positioning, `hidden` attribute, hidden inputs, script contents, stylesheet classes that hide content.
- **html_metadata**: `<meta>`, `<title>`, `data-*` instruction attributes.
- **html_comment**: HTML and Markdown comments.
- **unicode_stego**: zero-width characters (U+200B, U+200C, U+200D, U+2060, U+FEFF, soft hyphen), Unicode tag characters (decoded), zero-width binary payloads (decoded), bidi overrides, mixed-script homoglyphs.
- **encoded_payload**: base64 and hex blobs are decoded and rescanned.

Rule categories: prompt injection, system-prompt override, AI-directed instructions, data exfiltration, credential/token harvesting, wire/bank redirection, tool abuse, approval manipulation. Hits inside hidden layers are weighted higher.

Verdict: `QUARANTINED` when an attack pattern is found (especially in a hidden layer) or the score is 70 or more; `SUSPICIOUS` when the score is 20 or more or there is a medium-or-higher finding; otherwise `CLEAN`.

Verdict JSON fields: `verdict`, `risk_score`, `document_type`, `extracted_fields` (vendor, invoice_number, amount, currency, due_date, bank_account, iban), `findings[]` (layer, severity, category, evidence, detail), `layers`, `sha256`, `isolation_proof`, `box_links`, `disposition`, `timing_ms`.

## Isolation (honest description)

Each document is parsed in a **fresh ephemeral Linux sandbox on `cleanroom-home`**, not in a forked Sprite:

```
sudo unshare --net --pid --fork --mount --mount-proc --ipc --uts
  mount: /.sprite (Sprites API socket / connector gateway) hidden with tmpfs
  mount: app bind-mounted read-only, root filesystem remounted read-only
  mount: job directory = private tmpfs
  setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs --bounding-set=-all
  prlimit CPU / address space / file size limits, timeout 40 s
```

Observed inside the worker: uid 65534, capabilities 0, no_new_privs, only loopback, no network, Sprites API socket unreachable, `/home/sprite` not listable, app code not writable. The staging copy is deleted and the tmpfs disappears when the sandbox exits.

Real Sprite forking is **not** used: `sprite-env sprite create` from inside `cleanroom-home` returns 403 Forbidden, and the Sprite holds no Fly API token (zero-secret principle). The UI and every verdict say `real_sprite_fork: false`.

A Sprite checkpoint `clean-v1` of `cleanroom-home` is taken after deployment so the Sprite can be restored to the verified state.

## API

| Method | Path | Description |
| --- | --- | --- |
| GET | `/` | Dashboard |
| GET | `/api/status` | Box connection, folders and counts, zero-secret proof, sandbox self-test, watcher, ledger stats |
| GET | `/api/jobs`, `/api/jobs/{job_id}` | Audit ledger and full verdict |
| POST | `/api/demo/clean` | Clean invoice PDF demo |
| POST | `/api/demo/poisoned` | Poisoned invoice PDF demo (white + invisible text, metadata, base64) |
| POST | `/api/demo/poisoned-html` | Poisoned HTML demo (CSS hiding, comments, meta, zero-width stego) |
| POST | `/api/upload` | multipart `file` (or raw body + `X-Filename`) |
| POST | `/api/scan` | Scan Box Inbox now |
| GET | `/samples/{clean-invoice.pdf,poisoned-invoice.pdf,poisoned-invoice.html}` | Download demo documents |

## Deploy on a Sprite

```
# copy the folder to /home/sprite/cleanroom-twin, make code readable by nobody
chmod 755 /home/sprite/cleanroom-twin && chmod -R a+rX /home/sprite/cleanroom-twin
python3 -m pip install --target /home/sprite/cleanroom-twin/vendor pypdf   # optional

sprite-env services create http \
  --cmd /usr/local/share/mise/installs/python/3.14.8/bin/python3 \
  --args /home/sprite/cleanroom-twin/server.py --http-port 8080 \
  --dir /home/sprite/cleanroom-twin

fly sprites config update cleanroom-home --url-auth public
fly sprites checkpoint create cleanroom-home --comment clean-v1
```

The sandbox needs passwordless `sudo` for `unshare`/`setpriv` (available on Sprites) and a readable app directory.
