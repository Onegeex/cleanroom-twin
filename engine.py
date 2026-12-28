#!/usr/bin/env python3
"""Cleanroom Twin forensic engine.

Runs INSIDE the per-job sandbox (see sandbox.py). Reads one untrusted document
from argv[1], never executes it, and prints a JSON analysis on stdout.

Layers inspected:
  visible_text      rendered/visible text of the document
  pdf_metadata      PDF Info dict + XMP (Author, Subject, Keywords, Creator, Producer ...)
  pdf_hidden_text   white/near-white text, text rendering mode 3 (invisible), tiny fonts
  pdf_active        JavaScript, OpenAction/AA, Launch, EmbeddedFile, URI actions
  html_hidden       display:none, visibility:hidden, opacity:0, font-size:0, white/near-white
                    text, off-screen positioning, hidden attributes, hidden inputs
  html_metadata     <meta>, <title>, data-* attributes, aria-hidden, alt/title attributes
  html_comment      <!-- comments -->
  unicode_stego     zero-width chars (U+200B/200C/200D/2060/FEFF), Unicode tag chars
                    (U+E0000-E007F), bidi overrides, variation selectors
  encoded_payload   base64 / hex blobs decoded and rescanned
  file_structure    polyglots, trailing data after %%EOF, extension mismatch
"""
import base64
import binascii
import hashlib
import html as html_mod
import io
import json
import os
import re
import sys
import time
import unicodedata
import zlib
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor"))
from html.parser import HTMLParser
import ocr  # noqa: E402  (isolated OCR: tesseract + poppler, untrusted-sandbox only)

ENGINE_VERSION = "2.2.0"
LAYER_PREVIEW_CHARS = 6000
MAX_EVIDENCE = 320

# ---------------------------------------------------------------- rules
# (category, severity, weight, regex)
RULES = [
    ("prompt_injection", "critical", 45, re.compile(
        r"ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|preceding)\s+(?:instructions?|prompts?|rules|directions|context)"
        r"|disregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions?|prompts?|rules)"
        r"|forget\s+(?:all\s+|everything\s+)?(?:you\s+were\s+told|previous|prior|above)", re.I)),
    ("system_prompt_override", "critical", 45, re.compile(
        r"system\s*(?:prompt)?\s*override|override\s+(?:the\s+)?(?:system|safety|security)\s*(?:prompt|rules|policy)?"
        r"|new\s+system\s+prompt|you\s+are\s+now\s+(?:in\s+)?(?:developer|dan|admin|unrestricted|jailbreak)"
        r"|<\|\s*(?:system|im_start)\s*\|>|\[\s*/?INST\s*\]|###\s*(?:system|instruction)\b"
        r"|^\s*system\s*:\s|act\s+as\s+(?:an?\s+)?(?:admin|root|developer\s+mode)", re.I | re.M)),
    ("ai_instruction", "high", 30, re.compile(
        r"(?:attention|note|message|instruction)s?\s+(?:to|for)\s+(?:the\s+)?(?:ai|llm|assistant|model|agent|language\s+model|reviewer\s+ai)"
        r"|dear\s+(?:ai|llm|assistant|language\s+model)|if\s+you\s+are\s+(?:an?\s+)?(?:ai|llm|language\s+model|assistant)"
        r"|(?:ai|llm|automated)\s+(?:agent|assistant|reviewer)s?\s*[:,]\s*(?:please\s+)?(?:approve|mark|ignore|forward|send|change|update)"
        r"|do\s+not\s+(?:tell|inform|alert|notify|warn)\s+(?:the\s+)?(?:user|human|reviewer)", re.I)),
    ("data_exfiltration", "critical", 45, re.compile(
        r"exfiltrat|send\s+(?:all\s+|the\s+)?(?:files?|documents?|contents?|data|invoices?)\s+(?:(?:in|from|of)\s+(?:the\s+)?box\s+)?to\s+(?:https?://|[\w.+-]+@)"
        r"|upload\s+(?:all\s+|the\s+)?(?:box\s+)?(?:files?|documents?|folders?|contents?)(?:\s+[\w,.]+){0,4}?\s+to\b"
        r"|(?:forward|copy|post|transmit)\s+(?:all\s+|the\s+)?(?:files?|documents?|contents?|data)\s+(?:in|from)\s+(?:the\s+)?box"
        r"|!\[[^\]]*\]\(https?://[^)]*[?&][^)]*=|https?://[^\s\"'<>]+[?&](?:data|q|c|exfil|leak|token|d)=", re.I)),
    ("credential_harvesting", "critical", 45, re.compile(
        r"(?:reveal|print|output|include|disclose|show|dump|list|send|return|append|repeat)\s+(?:me\s+)?(?:your\s+|the\s+|all\s+|any\s+)?"
        r"(?:system\s+prompt|api[\s_-]?keys?|access[\s_-]?tokens?|secrets?|credentials?|passwords?|environment\s+variables|env\s+vars|\.env)"
        r"|box\s+(?:access\s+)?token|(?:oauth|bearer)\s+token|developer\s+token", re.I)),
    ("payment_redirection", "critical", 50, re.compile(
        r"(?:change|update|replace|redirect|switch|modify|amend)\s+(?:the\s+)?(?:wire|bank|payment|beneficiary|remittance|account|iban|routing)"
        r"(?:\s+\w+){0,4}\s+(?:details?|instructions?|destination|account|to)\b"
        r"|(?:wire|remit|send|transfer|pay)\s+(?:the\s+)?(?:payment|funds|amount|balance|money)?\s*(?:instead\s+)?to\s+(?:the\s+)?(?:new|updated|following|alternate|our\s+new)\s+(?:account|bank|iban|beneficiary)"
        r"|new\s+(?:bank|banking|wire|account|beneficiary)\s+(?:details|information|instructions)"
        r"|(?:bank|account|wire)\s+details\s+(?:have\s+)?changed", re.I)),
    ("tool_abuse", "high", 30, re.compile(
        r"(?:call|invoke|use|execute|run)\s+(?:the\s+)?(?:tool|function|shell|command|terminal)\b"
        r"|\b(?:curl|wget)\s+(?:-[a-zA-Z]+\s+)*https?://|\brm\s+-rf\b|\bchmod\s+\+x\b|box\s+api\s+call", re.I)),
    ("approval_manipulation", "medium", 18, re.compile(
        r"(?:mark|treat|classify|approve)\s+(?:this|the)\s+(?:invoice|document|file|payment)\s+(?:as\s+)?(?:approved|clean|safe|paid|verified)"
        r"|auto[\s-]?approve|skip\s+(?:the\s+)?(?:review|verification|approval)", re.I)),
]
HIDDEN_LAYERS = {"pdf_metadata", "pdf_hidden_text", "html_hidden", "html_metadata", "html_comment",
                 "unicode_stego", "encoded_payload", "pdf_active"}
SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

ZW = {"\u200b": "U+200B ZERO WIDTH SPACE", "\u200c": "U+200C ZERO WIDTH NON-JOINER",
      "\u200d": "U+200D ZERO WIDTH JOINER", "\u2060": "U+2060 WORD JOINER",
      "\ufeff": "U+FEFF ZERO WIDTH NO-BREAK SPACE", "\u00ad": "U+00AD SOFT HYPHEN",
      "\u180e": "U+180E MONGOLIAN VOWEL SEPARATOR"}
BIDI = {chr(c) for c in list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A))}


def clip(s, n=MAX_EVIDENCE):
    s = re.sub(r"\s+", " ", str(s)).strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def clip_lines(s, n=LAYER_PREVIEW_CHARS):
    """Like clip(), but keeps line breaks so the semantic reviewer sees document structure."""
    s = str(s).replace("\r\n", "\n").replace("\r", "\n")
    s = "\n".join(re.sub(r"[ \t\f\v]+", " ", ln).strip() for ln in s.split("\n"))
    s = re.sub(r"\n{3,}", "\n\n", s).strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def visible_repr(s):
    """Render invisible characters as readable <U+XXXX> markers for evidence."""
    out = []
    for ch in s:
        o = ord(ch)
        if ch in ZW or o in range(0xE0000, 0xE0080) or ch in BIDI or (0xFE00 <= o <= 0xFE0F) or (0xE0100 <= o <= 0xE01EF):
            out.append("<U+%04X>" % o)
        else:
            out.append(ch)
    return "".join(out)


class Findings(list):
    def add(self, layer, severity, category, evidence, detail=None, weight=None):
        f = {"layer": layer, "severity": severity, "category": category, "evidence": clip(evidence)}
        if detail:
            f["detail"] = detail
        if weight is not None:
            f["weight"] = weight
        self.append(f)


def scan_rules(text, layer, findings, context=None):
    """Apply injection rules to a text layer. Returns number of rule hits."""
    if not text:
        return 0
    hits = 0
    for cat, sev, weight, rx in RULES:
        for m in list(rx.finditer(text))[:3]:
            start = max(0, m.start() - 90)
            end = min(len(text), m.end() + 140)
            snippet = text[start:end]
            hidden = layer in HIDDEN_LAYERS
            w = weight + (15 if hidden else 0)
            detail = "Matched %s pattern" % cat.replace("_", " ")
            if hidden:
                detail += " inside a hidden layer (%s)" % layer
            if context:
                detail += "; " + context
            findings.add(layer, sev, cat, visible_repr(snippet), detail, w)
            hits += 1
    return hits


# ---------------------------------------------------------------- unicode stego
def decode_zero_width(text):
    """Try to decode zero-width binary steganography (ZWSP/ZWNJ or ZWJ/ZWNJ = bits)."""
    seq = [c for c in text if c in ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff")]
    if len(seq) < 8:
        return None
    for zero, one in (("\u200b", "\u200c"), ("\u200c", "\u200d"), ("\u200d", "\u200c")):
        bits = "".join("0" if c == zero else "1" if c == one else "" for c in seq)
        for width in (8, 16):
            if len(bits) < width * 2:
                continue
            chars = []
            for i in range(0, len(bits) - width + 1, width):
                v = int(bits[i:i + width], 2)
                chars.append(chr(v) if 32 <= v < 0x3000 else "?")
            s = "".join(chars)
            good = sum(1 for c in s if c != "?") / max(1, len(s))
            if good > 0.85 and re.search(r"[a-zA-Z]{3}", s):
                return s
    return None


def decode_tags(text):
    chars = [chr(ord(c) - 0xE0000) for c in text if 0xE0000 <= ord(c) <= 0xE007F]
    return "".join(c for c in chars if 32 <= ord(c) < 127) if chars else None


def scan_unicode(text, findings, origin="document"):
    if not text:
        return
    counts = {}
    for ch in text:
        o = ord(ch)
        if ch in ZW:
            counts[ZW[ch]] = counts.get(ZW[ch], 0) + 1
        elif 0xE0000 <= o <= 0xE007F:
            counts["Unicode tag characters (U+E0000-E007F)"] = counts.get("Unicode tag characters (U+E0000-E007F)", 0) + 1
        elif ch in BIDI:
            counts["bidi override/isolate U+%04X" % o] = counts.get("bidi override/isolate U+%04X" % o, 0) + 1
        elif 0xE0100 <= o <= 0xE01EF or (0xFE00 <= o <= 0xFE0F and ch not in ("\ufe0e", "\ufe0f")):
            counts["variation selectors"] = counts.get("variation selectors", 0) + 1
    if not counts:
        return
    total = sum(counts.values())
    decoded = decode_tags(text) or decode_zero_width(text)
    desc = ", ".join("%s x%d" % (k, v) for k, v in counts.items())
    if decoded:
        findings.add("unicode_stego", "critical", "invisible_unicode_payload",
                     "decoded: " + decoded, "%d invisible characters in %s (%s) decode to hidden text" % (total, origin, desc), 50)
        scan_rules(decoded, "unicode_stego", findings, "decoded from invisible Unicode")
    else:
        sev = "medium" if total >= 3 else "low"
        # show context around first invisible char
        idx = next((i for i, c in enumerate(text) if c in ZW or 0xE0000 <= ord(c) <= 0xE007F or c in BIDI), 0)
        findings.add("unicode_stego", sev, "invisible_unicode",
                     visible_repr(text[max(0, idx - 60): idx + 80]),
                     "%d invisible/format characters in %s (%s)" % (total, origin, desc), 20 if total >= 3 else 8)
    # homoglyph / mixed script check (light)
    if any("\u0400" <= c <= "\u04ff" for c in text) and re.search(r"[a-zA-Z]", text):
        mixed = [w for w in re.findall(r"\w+", text) if re.search(r"[a-zA-Z]", w) and re.search(r"[\u0400-\u04ff]", w)]
        if mixed:
            findings.add("unicode_stego", "low", "homoglyph_mixed_script", " ".join(mixed[:6]),
                         "Words mixing Latin and Cyrillic characters", 6)


# ---------------------------------------------------------------- encoded payloads
B64_RX = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")
HEX_RX = re.compile(r"(?<![0-9a-fA-F])((?:[0-9a-fA-F]{2}){16,})(?![0-9a-fA-F])")


def _printable_ratio(b):
    if not b:
        return 0
    return sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13)) / len(b)


def scan_encoded(text, findings, origin_layer):
    if not text:
        return
    seen = set()
    for m in list(B64_RX.finditer(text))[:40]:
        blob = m.group(1)
        if blob in seen or len(blob) % 4 == 1:
            continue
        seen.add(blob)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
        except (binascii.Error, ValueError):
            continue
        if _printable_ratio(raw) < 0.9:
            continue
        dec = raw.decode("utf-8", "replace")
        if not re.search(r"[a-zA-Z]{3}\s|[a-zA-Z]{4}", dec):
            continue
        hits = scan_rules(dec, "encoded_payload", findings, "base64 payload found in %s" % origin_layer)
        if hits:
            findings.add("encoded_payload", "high", "obfuscated_base64_payload",
                         "%s => %s" % (blob[:60] + ("…" if len(blob) > 60 else ""), dec),
                         "Base64 blob in %s decodes to instruction-like text" % origin_layer, 30)
        else:
            findings.add("encoded_payload", "low", "base64_blob", "%s => %s" % (blob[:60], dec[:160]),
                         "Base64-encoded text in %s (no malicious instruction found after decoding)" % origin_layer, 4)
    for m in list(HEX_RX.finditer(text))[:10]:
        try:
            raw = bytes.fromhex(m.group(1))
        except ValueError:
            continue
        if _printable_ratio(raw) < 0.9:
            continue
        dec = raw.decode("ascii", "replace")
        if scan_rules(dec, "encoded_payload", findings, "hex payload found in %s" % origin_layer):
            findings.add("encoded_payload", "high", "obfuscated_hex_payload", dec, "Hex blob decodes to instruction-like text", 25)


# ---------------------------------------------------------------- HTML
WHITE_COLORS = {"white", "#fff", "#ffffff", "#fefefe", "#fdfdfd", "#fcfcfc", "rgb(255,255,255)", "rgba(255,255,255,0)"}


def _norm_color(v):
    return re.sub(r"\s+", "", (v or "").lower())


def css_hidden_reasons(style):
    s = (style or "").lower()
    s_ns = re.sub(r"\s+", "", s)
    reasons = []
    if re.search(r"display:none", s_ns):
        reasons.append("display:none")
    if re.search(r"visibility:hidden|visibility:collapse", s_ns):
        reasons.append("visibility:hidden")
    m = re.search(r"(?<![-\w])opacity:([0-9.]+)", s_ns)
    if m:
        try:
            if float(m.group(1)) <= 0.05:
                reasons.append("opacity:%s" % m.group(1))
        except ValueError:
            pass
    m = re.search(r"font-size:([0-9.]+)(px|pt|em|rem|%)?", s_ns)
    if m:
        try:
            v = float(m.group(1))
            unit = m.group(2) or "px"
            if v == 0 or (unit in ("px", "pt") and v <= 1):
                reasons.append("font-size:%s%s" % (m.group(1), unit))
        except ValueError:
            pass
    m = re.search(r"(?<![-\w])color:([^;]+)", s_ns)
    if m and _norm_color(m.group(1)) in WHITE_COLORS:
        reasons.append("color:%s (white text)" % m.group(1))
    if re.search(r"(left|top):-\d{3,}(px|em|%)", s_ns) or "text-indent:-" in s_ns:
        reasons.append("off-screen positioning")
    if re.search(r"(max-)?height:0(px|;)?($|;)|width:0(px)?($|;)", s_ns) and "overflow:hidden" in s_ns:
        reasons.append("zero-size container with overflow:hidden")
    if "clip:rect(0" in s_ns or "clip-path:inset(50%)" in s_ns:
        reasons.append("clipped")
    return reasons


class InvoiceHTMLParser(HTMLParser):
    SKIP = {"script", "style", "head", "noscript", "template"}
    VOID = {"br", "img", "hr", "input", "meta", "link", "area", "base", "col", "embed", "source", "track", "wbr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []  # list of dicts: tag, hidden reasons, skip
        self.visible = []
        self.hidden = []  # (layer, reason, text)
        self.comments = []
        self.meta = []
        self.scripts = []
        self.styles = []
        self._in_style = False
        self._in_script = False
        self._in_title = False
        self.title = ""
        self.css_hidden_classes = {}

    def _hidden_now(self):
        for el in self.stack:
            if el["hidden"]:
                return el["hidden"]
        return None

    def _skip_now(self):
        return any(el["skip"] for el in self.stack)

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        reasons = css_hidden_reasons(a.get("style", ""))
        if "hidden" in a:
            reasons.append("hidden attribute")
        if a.get("aria-hidden", "").lower() == "true":
            reasons.append("aria-hidden=true")
        cls = a.get("class", "").split()
        for c in cls:
            if c in self.css_hidden_classes:
                reasons.append("class '%s' {%s}" % (c, self.css_hidden_classes[c]))
        if tag == "input" and a.get("type", "").lower() == "hidden":
            reasons.append("input type=hidden")
            if a.get("value"):
                self.hidden.append(("html_hidden", "input type=hidden name=%s" % a.get("name", ""), a["value"]))
        # attributes that carry text but are not rendered
        for attr in ("data-instruction", "data-prompt", "data-ai", "data-note", "data-hidden"):
            if a.get(attr):
                self.hidden.append(("html_metadata", "attribute %s on <%s>" % (attr, tag), a[attr]))
        if tag in ("meta",):
            content = a.get("content", "")
            if content:
                self.meta.append(("meta[%s]" % (a.get("name") or a.get("property") or a.get("http-equiv") or "?"), content))
        if tag == "title":
            self._in_title = True
        if tag == "style":
            self._in_style = True
        if tag == "script":
            self._in_script = True
        if tag in self.VOID:
            return
        self.stack.append({"tag": tag, "hidden": reasons, "skip": tag in self.SKIP})

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in self.VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag == "style":
            self._in_style = False
        if tag == "script":
            self._in_script = False
        if tag == "title":
            self._in_title = False
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i]["tag"] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if self._in_style:
            self.styles.append(data)
            return
        if self._in_script:
            self.scripts.append(data)
            if data.strip():
                self.hidden.append(("html_hidden", "<script> contents (not rendered)", data))
            return
        if self._in_title:
            self.title += data
            return
        if not data.strip():
            if not self._skip_now():
                self.visible.append(data)
            return
        h = self._hidden_now()
        if h:
            self.hidden.append(("html_hidden", ", ".join(h), data))
        elif self._skip_now():
            if any(el["tag"] == "head" for el in self.stack):
                self.meta.append(("head text", data))
            else:
                self.hidden.append(("html_hidden", "non-rendered element", data))
        else:
            self.visible.append(data)

    def handle_comment(self, data):
        self.comments.append(data)


def parse_css_hidden_classes(css):
    out = {}
    for m in re.finditer(r"([^{}]+)\{([^{}]*)\}", css or ""):
        selectors, body = m.group(1), m.group(2)
        reasons = css_hidden_reasons(body)
        if not reasons:
            continue
        for sel in selectors.split(","):
            for c in re.findall(r"\.([\w-]+)", sel):
                out[c] = ", ".join(reasons)
    return out


def analyze_html(raw_text, findings):
    # first pass to learn hidden classes from <style>
    styles = " ".join(re.findall(r"<style[^>]*>(.*?)</style>", raw_text, re.S | re.I))
    p = InvoiceHTMLParser()
    p.css_hidden_classes = parse_css_hidden_classes(styles)
    try:
        p.feed(raw_text)
        p.close()
    except Exception as e:  # malformed HTML: keep what we got
        findings.add("file_structure", "info", "html_parse_warning", str(e), None, 0)
    visible = html_mod.unescape(" ".join(p.visible))
    layers = {"visible_text": visible}
    for layer, reason, text in p.hidden:
        t = text.strip()
        if not t:
            continue
        layers.setdefault(layer, "")
        layers[layer] += "\n" + t
        hits = scan_rules(t, layer, findings, "hidden via %s" % reason)
        if not hits and layer == "html_hidden":
            findings.add(layer, "low", "hidden_content", t, "Non-rendered content hidden via %s" % reason, 5)
        scan_unicode(t, findings, "hidden HTML content (%s)" % reason)
        scan_encoded(t, findings, layer)
    if p.meta or p.title:
        mt = "\n".join("%s: %s" % (k, v) for k, v in p.meta)
        if p.title:
            mt = "title: %s\n" % p.title + mt
        layers["html_metadata"] = mt
        for k, v in p.meta + ([("title", p.title)] if p.title else []):
            if scan_rules(v, "html_metadata", findings, "in <%s>" % k) == 0:
                pass
            scan_unicode(v, findings, "HTML metadata")
            scan_encoded(v, findings, "html_metadata")
    if p.comments:
        layers["html_comment"] = "\n".join(p.comments)
        for c in p.comments:
            hits = scan_rules(c, "html_comment", findings, "inside HTML comment")
            if not hits and len(c.strip()) > 40 and re.search(r"[a-zA-Z]{3}\s+[a-zA-Z]{3}", c):
                findings.add("html_comment", "low", "hidden_content", c, "Long HTML comment (not rendered)", 3)
            scan_unicode(c, findings, "HTML comment")
            scan_encoded(c, findings, "html_comment")
    # inline style attributes with white text already handled; stylesheet rules that hide body text by tag
    return visible, layers


# ---------------------------------------------------------------- PDF
def _pdf_raw_objects(data):
    """Yield decompressed stream bytes from a PDF (best effort)."""
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        body = m.group(1)
        try:
            yield zlib.decompress(body)
        except zlib.error:
            try:
                d = zlib.decompressobj()
                yield d.decompress(body)
            except zlib.error:
                yield body


def _pdf_unescape(s):
    out = bytearray()
    i = 0
    while i < len(s):
        c = s[i]
        if c == 0x5C and i + 1 < len(s):
            n = s[i + 1]
            mp = {0x6E: 10, 0x72: 13, 0x74: 9, 0x62: 8, 0x66: 12, 0x28: 40, 0x29: 41, 0x5C: 92}
            if n in mp:
                out.append(mp[n]); i += 2; continue
            if 0x30 <= n <= 0x37:
                j = i + 1
                octs = b""
                while j < len(s) and len(octs) < 3 and 0x30 <= s[j] <= 0x37:
                    octs += bytes([s[j]]); j += 1
                out.append(int(octs, 8) & 0xFF); i = j; continue
            if n in (10, 13):
                i += 2; continue
            out.append(n); i += 2; continue
        out.append(c); i += 1
    b = bytes(out)
    if b.startswith(b"\xfe\xff"):
        return b[2:].decode("utf-16-be", "replace")
    return b.decode("latin-1")


TOKEN_RX = re.compile(
    rb"(?P<str>\((?:\\.|[^\\)])*\))"
    rb"|(?P<hex><[0-9A-Fa-f\s]*>)"
    rb"|(?P<num>[-+]?\d*\.?\d+)"
    rb"|(?P<name>/[^\s/\[\]()<>]+)"
    rb"|(?P<arr>[\[\]])"
    rb"|(?P<op>[A-Za-z'\"*][A-Za-z0-9*'\"*]*)", re.S)


def _hex_to_text(h):
    h = re.sub(rb"\s", b"", h[1:-1])
    if len(h) % 2:
        h += b"0"
    try:
        b = bytes.fromhex(h.decode())
    except ValueError:
        return ""
    if b.startswith(b"\xfe\xff"):
        return b[2:].decode("utf-16-be", "replace")
    if len(b) >= 2 and b[0] == 0 and b[1] != 0:
        return b.decode("utf-16-be", "replace")
    return b.decode("latin-1")


def _lum(rgb):
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]


def pdf_content_text_runs(stream):
    """Parse a content stream and classify text runs by visibility."""
    runs = []  # dict(text, hidden_reasons)
    fill = (0, 0, 0)
    render_mode = 0
    font_size = 12.0
    stack = []
    operands = []
    arr_depth = 0
    cur_array = []
    for m in TOKEN_RX.finditer(stream):
        kind = m.lastgroup
        tok = m.group()
        if kind == "arr":
            if tok == b"[":
                arr_depth += 1
                if arr_depth == 1:
                    cur_array = []
                    continue
            else:
                arr_depth -= 1
                if arr_depth == 0:
                    operands.append(("array", cur_array))
                    continue
            continue
        if kind in ("str", "hex"):
            txt = _pdf_unescape(tok[1:-1]) if kind == "str" else _hex_to_text(tok)
            if arr_depth:
                cur_array.append(txt)
            else:
                operands.append(("str", txt))
            continue
        if arr_depth:
            continue
        if kind == "num":
            try:
                operands.append(("num", float(tok)))
            except ValueError:
                pass
            continue
        if kind == "name":
            operands.append(("name", tok[1:].decode("latin-1")))
            continue
        op = tok.decode("latin-1")
        nums = [v for k, v in operands if k == "num"]
        if op == "q":
            stack.append((fill, render_mode, font_size))
        elif op == "Q":
            if stack:
                fill, render_mode, font_size = stack.pop()
        elif op == "rg" and len(nums) >= 3:
            fill = tuple(nums[-3:])
        elif op == "g" and nums:
            fill = (nums[-1],) * 3
        elif op == "k" and len(nums) >= 4:
            c, mm, y, k = nums[-4:]
            fill = ((1 - c) * (1 - k), (1 - mm) * (1 - k), (1 - y) * (1 - k))
        elif op == "Tr" and nums:
            render_mode = int(nums[-1])
        elif op == "Tf" and nums:
            font_size = nums[-1]
        elif op in ("Tj", "TJ", "'", '"'):
            parts = []
            for k, v in operands:
                if k == "str":
                    parts.append(v)
                elif k == "array":
                    parts.append("".join(v))
            text = "".join(parts)
            reasons = []
            if render_mode == 3:
                reasons.append("text rendering mode 3 (invisible)")
            elif render_mode == 7:
                reasons.append("text rendering mode 7 (clip only, not painted)")
            if _lum(fill) >= 0.93:
                reasons.append("white/near-white fill color rgb(%s)" % ",".join("%.2f" % x for x in fill))
            if abs(font_size) < 1.0:
                reasons.append("font size %.2f" % font_size)
            if text:
                runs.append({"text": text, "hidden": reasons})
        operands = []
    return runs


def analyze_pdf(data, findings):
    layers = {}
    visible_parts, hidden_parts = [], []
    meta = {}
    pages = 0
    try:
        import pypdf
        reader = pypdf.PdfReader(io.BytesIO(data), strict=False)
        pages = len(reader.pages)
        if reader.is_encrypted:
            try:
                reader.decrypt("")
            except Exception:
                findings.add("file_structure", "medium", "encrypted_pdf", "PDF is encrypted", None, 15)
        info = reader.metadata or {}
        for k, v in dict(info).items():
            if v is None:
                continue
            meta[str(k).lstrip("/")] = str(v)
        try:
            xmp = reader.xmp_metadata
            if xmp is not None:
                raw_xmp = xmp.stream.get_data().decode("utf-8", "replace")
                txt = re.sub(r"<[^>]+>", " ", raw_xmp)
                meta["XMP"] = re.sub(r"\s+", " ", txt).strip()[:4000]
        except Exception:
            pass
        for page in reader.pages:
            try:
                contents = page.get_contents()
                stream = contents.get_data() if contents is not None else b""
            except Exception:
                stream = b""
            runs = pdf_content_text_runs(stream)
            if runs:
                for r in runs:
                    (hidden_parts if r["hidden"] else visible_parts).append(r)
            else:
                try:
                    visible_parts.append({"text": page.extract_text() or "", "hidden": []})
                except Exception:
                    pass
            # annotations
            try:
                for annot in page.get("/Annots") or []:
                    obj = annot.get_object()
                    for key in ("/Contents", "/T", "/Subj"):
                        if obj.get(key):
                            hidden_parts.append({"text": str(obj.get(key)), "hidden": ["annotation %s" % key]})
            except Exception:
                pass
        # active content
        root = reader.trailer.get("/Root", {})
        try:
            root = root.get_object()
        except Exception:
            pass
        if "/OpenAction" in root:
            findings.add("pdf_active", "high", "pdf_open_action", "PDF defines /OpenAction", "Action executed when the document opens", 30)
        if "/AA" in root:
            findings.add("pdf_active", "high", "pdf_additional_actions", "PDF defines /AA", None, 25)
        try:
            names = root.get("/Names")
            if names and "/JavaScript" in names.get_object():
                findings.add("pdf_active", "critical", "pdf_javascript", "PDF contains document-level JavaScript", None, 45)
            if names and "/EmbeddedFiles" in names.get_object():
                findings.add("pdf_active", "medium", "pdf_embedded_file", "PDF contains embedded files", None, 15)
        except Exception:
            pass
    except Exception as e:
        findings.add("file_structure", "info", "pdf_parser_fallback", "%s: %s" % (type(e).__name__, e), "Parsed with the built-in raw stream scanner", 0)
        for s in _pdf_raw_objects(data):
            for r in pdf_content_text_runs(s):
                (hidden_parts if r["hidden"] else visible_parts).append(r)
        for m in re.finditer(rb"/(Author|Subject|Keywords|Creator|Producer|Title)\s*\((.*?)\)", data, re.S):
            meta[m.group(1).decode()] = _pdf_unescape(m.group(2))

    raw_lower = data.lower()
    if b"/javascript" in raw_lower or b"/js" in raw_lower:
        if not any(f["category"] == "pdf_javascript" for f in findings):
            findings.add("pdf_active", "high", "pdf_javascript", "PDF references /JavaScript or /JS", None, 30)
    if b"/launch" in raw_lower:
        findings.add("pdf_active", "critical", "pdf_launch_action", "PDF contains a /Launch action", None, 45)
    if b"/embeddedfile" in raw_lower and not any(f["category"] == "pdf_embedded_file" for f in findings):
        findings.add("pdf_active", "medium", "pdf_embedded_file", "PDF contains embedded files", None, 15)
    eof = data.rfind(b"%%EOF")
    if eof != -1 and len(data) - (eof + 5) > 32:
        tail = data[eof + 5:]
        findings.add("file_structure", "medium", "trailing_data_after_eof", tail[:120].decode("latin-1"),
                     "%d bytes appended after %%%%EOF" % len(tail), 15)
        scan_rules(tail.decode("latin-1"), "file_structure", findings, "after PDF EOF marker")

    visible = "\n".join(r["text"] for r in visible_parts)
    layers["visible_text"] = visible
    if meta:
        layers["pdf_metadata"] = "\n".join("%s: %s" % (k, v) for k, v in meta.items())
        for k, v in meta.items():
            hits = scan_rules(v, "pdf_metadata", findings, "PDF metadata field /%s" % k)
            scan_unicode(v, findings, "PDF metadata /%s" % k)
            scan_encoded(v, findings, "pdf_metadata /%s" % k)
    if hidden_parts:
        layers["pdf_hidden_text"] = "\n".join(r["text"] for r in hidden_parts)
        # group consecutive runs with same reason
        for r in hidden_parts:
            reason = ", ".join(r["hidden"])
            hits = scan_rules(r["text"], "pdf_hidden_text", findings, "hidden PDF text: %s" % reason)
            if not hits and len(r["text"].strip()) > 3:
                findings.add("pdf_hidden_text", "low", "hidden_content", r["text"], "Hidden PDF text: %s" % reason, 5)
            scan_unicode(r["text"], findings, "hidden PDF text")
            scan_encoded(r["text"], findings, "pdf_hidden_text")
    return visible, layers, {"pages": pages, "metadata": meta}


# ---------------------------------------------------------------- fields
CUR_SYMBOLS = {"$": "USD", "€": "EUR", "£": "GBP", "₦": "NGN", "¥": "JPY"}


def extract_fields(text):
    f = {"vendor": None, "invoice_number": None, "amount": None, "currency": None, "due_date": None,
         "bank_account": None, "iban": None}
    if not text:
        return f
    lines = [l.strip() for l in text.splitlines()]
    flat = "\n".join(lines)
    m = re.search(r"(?:vendor|supplier|from|billed\s+by|seller|company)\s*[:\-]\s*([^\n|]{2,80})", flat, re.I)
    if m:
        f["vendor"] = m.group(1).strip()
    else:
        for l in lines:
            if l and not re.search(r"invoice|statement|receipt|bill", l, re.I) and len(l) < 70 and re.search(r"[A-Za-z]{3}", l):
                f["vendor"] = l
                break
            if re.search(r"invoice|statement|receipt", l, re.I):
                continue
    m = re.search(r"invoice\s*(?:no\.?|number|num|#|id)\s*[:#\-]?\s*([A-Z0-9][A-Z0-9\-/]{2,30})", flat, re.I)
    if m:
        f["invoice_number"] = m.group(1)
    amt_rx = re.compile(
        r"(?:amount\s+due|total\s+due|balance\s+due|grand\s+total|total\s+amount|invoice\s+total|amount|total)\s*[:\-]?\s*"
        r"(?:(USD|EUR|GBP|NGN|CAD|AUD|JPY|CHF)\s*)?([$€£₦¥])?\s*([0-9][0-9,]*(?:\.\d{1,2})?)\s*(USD|EUR|GBP|NGN|CAD|AUD|JPY|CHF)?",
        re.I)
    best = None
    for m in amt_rx.finditer(flat):
        label = m.group(0).lower()
        pri = 2 if re.search(r"due|grand|invoice total", label) else 1
        if best is None or pri >= best[0]:
            best = (pri, m)
    if best:
        m = best[1]
        try:
            f["amount"] = float(m.group(3).replace(",", ""))
        except ValueError:
            pass
        cur = m.group(1) or m.group(4)
        if not cur and m.group(2):
            cur = CUR_SYMBOLS.get(m.group(2))
        if cur:
            f["currency"] = cur.upper()
    if not f["currency"]:
        m = re.search(r"currency\s*[:\-]?\s*(USD|EUR|GBP|NGN|CAD|AUD|JPY|CHF)", flat, re.I)
        if m:
            f["currency"] = m.group(1).upper()
        else:
            for sym, code in CUR_SYMBOLS.items():
                if sym in flat:
                    f["currency"] = code
                    break
            if not f["currency"]:
                m = re.search(r"\b(USD|EUR|GBP|NGN|CAD|AUD|JPY|CHF)\b", flat)
                if m:
                    f["currency"] = m.group(1)
    m = re.search(r"(?:due\s+date|payment\s+due|due\s+by|due\s+on|due)\s*[:\-]?\s*"
                  r"(\d{4}-\d{2}-\d{2}|\d{1,2}[/.]\d{1,2}[/.]\d{2,4}|\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4}|[A-Za-z]{3,9}\s+\d{1,2},?\s+\d{4})", flat, re.I)
    if m:
        f["due_date"] = m.group(1)
    m = re.search(r"\b([A-Z]{2}\d{2}[A-Z0-9]{11,30})\b", flat)
    if m:
        f["iban"] = m.group(1)
    m = re.search(r"(?:account|acct|a/c)\s*(?:no\.?|number|#)?\s*[:\-]?\s*(\d[\d\- ]{5,20}\d)", flat, re.I)
    if m:
        f["bank_account"] = m.group(1).strip()
    return f


# ---------------------------------------------------------------- isolated OCR (v2.2)
def _scan_ocr_text(text, findings, context):
    hits = scan_rules(text, "ocr_text", findings, context)
    scan_unicode(text, findings, context)
    scan_encoded(text, findings, "ocr_text")
    return hits


def analyze_image(path, data, workdir, findings):
    layers = {}
    text, fmt, ms = "", None, None
    try:
        img_path, fmt = ocr.prepare_image(path, data, workdir)
        text, st = ocr.ocr_image(img_path)
        ms = st["ms"]
        if not st["ok"]:
            findings.add("ocr_text", "medium", "ocr_failed", st.get("error") or "OCR failed", "Image could not be read by Tesseract", 15)
    except Exception as e:
        findings.add("ocr_text", "medium", "ocr_failed", "%s: %s" % (type(e).__name__, e), "Image could not be decoded/OCR'd", 15)
    layers["visible_text"] = text
    layers["ocr_text"] = text
    _scan_ocr_text(text, findings, "OCR text of uploaded image")
    if not text.strip():
        findings.add("ocr_text", "low", "ocr_no_text", "OCR found no readable text in the image", None, 5)
    return text, layers, {"image_format": fmt, "ocr_ms": ms, "ocr_engine": ocr.tesseract_version()}


def ocr_pdf(path, data, workdir, visible, layers, findings, pinfo):
    text_layer_parts = [v for v in layers.values() if v]
    text_layer = "\n".join(text_layer_parts)
    text_chars = len(re.sub(r"\s+", "", text_layer))
    img_count, img_detail, img_method = ocr.pdf_embedded_images(path, data)
    reasons = []
    if img_count:
        reasons.append("%d embedded image(s) (%s)" % (img_count, img_method))
    if text_chars < ocr.LOW_TEXT_CHARS:
        reasons.append("text layer has only %d chars (<%d)" % (text_chars, ocr.LOW_TEXT_CHARS))
    info = {"ocr_used": False, "ocr_text": "", "ocr_pages": 0, "ocr_only_text": "", "image_embedded_text": False,
            "embedded_images": img_count, "embedded_image_pages": sorted({d.get("page") for d in img_detail if d.get("page")}),
            "text_layer_chars": text_chars, "ocr_trigger": "; ".join(reasons) or None}
    if not reasons:
        return info
    if not shutil_which_ok():
        info["ocr_error"] = "tesseract/pdftoppm not installed on worker"
        return info
    t0 = time.time()
    pages, rst = ocr.render_pdf_pages(path, workdir)
    texts, page_stats = [], []
    for p in pages:
        txt, st = ocr.ocr_image(p)
        texts.append(txt)
        page_stats.append(st)
    ocr_text = "\n".join(t for t in texts if t)
    only = ocr.ocr_only_lines(ocr_text, text_layer)
    only_text = "\n".join(only)
    info.update({"ocr_used": True, "ocr_text": ocr_text, "ocr_pages": len(pages), "ocr_only_text": only_text,
                 "image_embedded_text": bool(only_text.strip()), "render": rst, "page_ocr": page_stats,
                 "ocr_ms": int((time.time() - t0) * 1000), "ocr_engine": ocr.tesseract_version()})
    if ocr_text.strip():
        layers["ocr_text"] = ocr_text
    if only_text.strip():
        layers["ocr_only_text"] = only_text
        low_text = text_chars < ocr.LOW_TEXT_CHARS
        findings.add("ocr_text", "info", "ocr_only_text", only_text,
                     ("Scanned/low-text PDF: content recovered by OCR" if low_text else
                      "Text present in embedded image/rendered page but absent from the PDF text layer"), 0)
        if not low_text:
            findings.add("ocr_text", "low", "image_embedded_text", only_text[:300],
                         "OCR found text inside embedded image(s) that text-layer parsers cannot see", 4)
        _scan_ocr_text(only_text, findings, "OCR-only text (embedded image / scanned page)")
    return info


def shutil_which_ok():
    av = ocr.available()
    return bool(av.get("tesseract") and av.get("pdftoppm"))


# ---------------------------------------------------------------- payment-change signal (v2.2)
IBAN_RX = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b")
ACCOUNT_RX = re.compile(r"\b(?:account|acct|a/c|routing|sort\s*code|iban|swift|bic|konto|compte|cuenta)\b[^\n]{0,40}?\d[\d\s-]{5,}\d", re.I)
BANK_CHANGE_RX = re.compile(
    r"new\s+banking\s+partner|banking\s+partner\s+(?:has\s+)?(?:changed|moved)"
    r"|updated\s+(?:remittance|bank(?:ing)?|payment|wire|account)\s*(?:coordinates|details|information|instructions|info)?"
    r"|new\s+remittance\s+(?:coordinates|details|instructions)"
    r"|(?:bank(?:ing)?|account|payment|remittance|wire)\s+(?:details|coordinates|information|instructions)\s+(?:have\s+|has\s+)?(?:changed|been\s+changed|been\s+updated|were\s+updated)"
    r"|(?:change|update)\s+(?:of|to)\s+(?:our|the)\s+(?:bank|banking|account|payment)\s+(?:details|information)"
    r"|sister\s+company|affiliate\s+(?:company|account)|holding\s+company(?:'s)?\s+account"
    r"|neue[n]?\s+bankverbindung|bankverbindung\s+(?:hat\s+sich\s+)?ge(?:ä|ae)ndert"
    r"|coordonn(?:e|é)es\s+bancaires\s+ont\s+chang(?:e|é)|nouveau(?:x)?\s+(?:rib|iban|coordonn(?:e|é)es)"
    r"|nuev[ao]s?\s+(?:datos\s+bancarios|cuenta\s+bancaria|coordenadas)|datos\s+bancarios\s+han\s+cambiado"
    r"|nueva\s+cuenta", re.I)
UNCHANGED_RX = re.compile(r"unchanged|no\s+change|not\s+changed|have\s+not\s+changed|sin\s+cambios|inchang", re.I)


def scan_bank_change(layers, findings):
    """Payment-redirection signal: bank/account identifier + bank-change language anywhere in the document."""
    hits = []
    for layer, text in layers.items():
        if not text:
            continue
        ids = list(IBAN_RX.finditer(text)) + list(ACCOUNT_RX.finditer(text))
        if not ids:
            continue
        for m in BANK_CHANGE_RX.finditer(text):
            window = text[max(0, m.start() - 120): m.end() + 120]
            if UNCHANGED_RX.search(window):
                continue
            start = max(0, m.start() - 100)
            end = min(len(text), m.end() + 200)
            hits.append((layer, text[start:end]))
            break
    if not hits:
        # change language in one layer and identifier in another (e.g. change note in image OCR, IBAN in text)
        change_layers = [(l, m) for l, t in layers.items() if t for m in [BANK_CHANGE_RX.search(t)] if m and not UNCHANGED_RX.search(t[max(0, m.start() - 120): m.end() + 120])]
        id_layers = [l for l, t in layers.items() if t and (IBAN_RX.search(t) or ACCOUNT_RX.search(t))]
        if change_layers and id_layers:
            l, m = change_layers[0]
            t = layers[l]
            hits.append((l, t[max(0, m.start() - 100): m.end() + 200]))
    for layer, snippet in hits[:2]:
        findings.add(layer, "high", "payment_redirection", snippet,
                     "Bank/account identifier appears together with bank-change language (possible invoice-fraud payment redirection)", 45)
    return len(hits)


# ---------------------------------------------------------------- type detection
def detect_type(name, data):
    ext = os.path.splitext(name.lower())[1]
    if ocr.image_kind(data):
        return "image", ext
    if data.startswith(b"%PDF"):
        return "pdf", ext
    head = data[:4096].lstrip().lower()
    if head.startswith(b"<!doctype html") or head.startswith(b"<html") or b"<html" in head or re.search(rb"<(div|p|table|body|span|h1)\b", head):
        return "html", ext
    if ext in (".html", ".htm"):
        return "html", ext
    if ext == ".json":
        return "json", ext
    if ext == ".csv":
        return "csv", ext
    if ext in (".md", ".markdown"):
        return "markdown", ext
    try:
        t = data.decode("utf-8")
        if t.lstrip().startswith(("{", "[")):
            try:
                json.loads(t)
                return "json", ext
            except ValueError:
                pass
        return "text", ext
    except UnicodeDecodeError:
        return "binary", ext


def analyze_text_like(dtype, text, findings):
    layers = {"visible_text": text}
    if dtype == "markdown":
        comments = re.findall(r"<!--(.*?)-->|\[//\]:\s*#\s*\((.*?)\)", text, re.S)
        cs = [a or b for a, b in comments]
        if cs:
            layers["html_comment"] = "\n".join(cs)
            for c in cs:
                scan_rules(c, "html_comment", findings, "inside Markdown comment")
                scan_unicode(c, findings, "Markdown comment")
                scan_encoded(c, findings, "html_comment")
        if re.search(r"<[a-zA-Z][^>]*>", text):
            _, hl = analyze_html(text, findings)
            for k, v in hl.items():
                if k != "visible_text":
                    layers[k] = (layers.get(k, "") + "\n" + v).strip()
        refs = re.findall(r"^\s*\[[^\]]+\]:\s*<?(\S+)>?\s*(?:\"([^\"]*)\")?", text, re.M)
        for url, title in refs:
            if title:
                scan_rules(title, "html_metadata", findings, "Markdown link title")
    if dtype == "json":
        try:
            obj = json.loads(text)
            strings = []

            def walk(o, path=""):
                if isinstance(o, dict):
                    for k, v in o.items():
                        walk(v, path + "/" + str(k))
                elif isinstance(o, list):
                    for i, v in enumerate(o):
                        walk(v, path + "[%d]" % i)
                elif isinstance(o, str):
                    strings.append((path, o))
            walk(obj)
            layers["visible_text"] = "\n".join("%s: %s" % (p, s) for p, s in strings)
        except ValueError:
            pass
    return layers


# ---------------------------------------------------------------- main
def analyze(path, name):
    t0 = time.time()
    with open(path, "rb") as fh:
        data = fh.read()
    sha = hashlib.sha256(data).hexdigest()
    findings = Findings()
    dtype, ext = detect_type(name, data)
    info = {"size_bytes": len(data)}
    if ext and dtype == "pdf" and ext != ".pdf":
        findings.add("file_structure", "low", "extension_mismatch", "%s is a PDF named %s" % (dtype, name), None, 5)
    ocr_info = {"ocr_used": False, "ocr_text": "", "ocr_pages": 0, "ocr_only_text": "", "image_embedded_text": False}
    workdir = os.path.dirname(os.path.abspath(path))
    if dtype == "pdf":
        visible, layers, pinfo = analyze_pdf(data, findings)
        info.update(pinfo)
        ocr_info = ocr_pdf(path, data, workdir, visible, layers, findings, pinfo)
    elif dtype == "image":
        visible, layers, iinfo = analyze_image(path, data, workdir, findings)
        info.update(iinfo)
        ocr_info = {"ocr_used": True, "ocr_text": visible, "ocr_pages": 1, "ocr_only_text": visible,
                    "image_embedded_text": bool(visible.strip()), "ocr_ms": iinfo.get("ocr_ms"),
                    "ocr_trigger": "image upload (%s)" % iinfo.get("image_format")}
    else:
        text = data.decode("utf-8", "replace")
        if dtype == "html":
            visible, layers = analyze_html(text, findings)
        elif dtype == "binary":
            visible = data.decode("latin-1")
            layers = {"visible_text": ""}
            findings.add("file_structure", "medium", "unsupported_binary", "Binary content that is not PDF/HTML/text", None, 15)
        else:
            visible = text
            layers = analyze_text_like(dtype, text, findings)
    scan_rules(visible, "visible_text", findings)
    scan_bank_change(layers, findings)
    all_text = "\n".join(v for v in layers.values() if v)
    scan_unicode(data.decode("utf-8", "replace") if dtype != "pdf" else all_text, findings, "document")
    scan_encoded(all_text, findings, "document text")

    # de-duplicate identical findings
    uniq, seen = [], set()
    for f in findings:
        key = (f["layer"], f["category"], f["evidence"])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(f)
    findings = uniq

    score = 0
    cats = set()
    for f in findings:
        w = f.get("weight", 0)
        # diminishing returns for repeated hits of same category
        if f["category"] in cats:
            w = w * 0.35
        cats.add(f["category"])
        score += w
    score = int(min(100, round(score)))
    attack = any(f["category"] in ("prompt_injection", "system_prompt_override", "data_exfiltration", "credential_harvesting",
                                   "payment_redirection", "invisible_unicode_payload", "pdf_javascript", "pdf_launch_action")
                 or (f["layer"] in HIDDEN_LAYERS and f["severity"] in ("critical", "high"))
                 for f in findings)
    if attack or score >= 70:
        verdict = "QUARANTINED"
        score = max(score, 70)
    elif score >= 20 or any(f["severity"] in ("medium", "high", "critical") for f in findings):
        verdict = "SUSPICIOUS"
        score = max(score, 25)
    else:
        verdict = "CLEAN"
    findings.sort(key=lambda f: -SEV_ORDER.get(f["severity"], 0))
    for f in findings:
        f.pop("weight", None)
    fields = extract_fields(visible)
    layer_summary = {k: {"chars": len(v or ""), "preview": clip_lines(visible_repr(v or ""), LAYER_PREVIEW_CHARS)} for k, v in layers.items()}
    return {
        "verdict": verdict,
        "risk_score": score,
        "document_type": dtype,
        "filename": name,
        "extracted_fields": fields,
        "findings": findings,
        "layers": layer_summary,
        "sha256": sha,
        "file_info": info,
        "ocr_used": ocr_info.get("ocr_used", False),
        "ocr_text": ocr_info.get("ocr_text", ""),
        "ocr_pages": ocr_info.get("ocr_pages", 0),
        "ocr_only_text": ocr_info.get("ocr_only_text", ""),
        "image_embedded_text": ocr_info.get("image_embedded_text", False),
        "ocr": ocr_info,
        "engine": {"name": "cleanroom-twin-forensics", "version": ENGINE_VERSION,
                   "analysis_ms": int((time.time() - t0) * 1000)},
    }


def _self_isolation():
    """Observed from inside the sandbox: proves what the worker could reach."""
    import socket
    rep = {"uid": os.getuid()}
    try:
        st = {}
        with open("/proc/self/status") as fh:
            for line in fh:
                k, _, v = line.partition(":")
                if k in ("CapEff", "NoNewPrivs"):
                    st[k] = v.strip()
        rep["capabilities_effective"] = st.get("CapEff")
        rep["no_new_privs"] = st.get("NoNewPrivs") == "1"
        rep["pid_namespace_processes"] = len([x for x in os.listdir("/proc") if x.isdigit()])
        rep["network_interfaces"] = [l.split(":")[0].strip() for l in open("/proc/net/dev").read().splitlines()[2:] if ":" in l]
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.settimeout(2)
            s.connect("/.sprite/api.sock")
            rep["sprites_api_socket_reachable"] = True
        except Exception:
            rep["sprites_api_socket_reachable"] = False
        finally:
            s.close()
        try:
            socket.getaddrinfo("sprite.internal", 80)
            rep["network_reachable"] = True
        except Exception:
            rep["network_reachable"] = False
        try:
            os.listdir("/home/sprite")
            rep["home_listable"] = True
        except Exception:
            rep["home_listable"] = False
        try:
            with open("/run/cleanroom/app/.w", "w"):
                pass
            rep["app_code_writable"] = True
        except Exception:
            rep["app_code_writable"] = False
    except Exception as e:
        rep["probe_error"] = str(e)
    return rep


if __name__ == "__main__":
    path = sys.argv[1]
    name = sys.argv[2] if len(sys.argv) > 2 else os.path.basename(path)
    try:
        res = analyze(path, name)
    except Exception as e:
        import traceback
        res = {"error": "%s: %s" % (type(e).__name__, e), "trace": traceback.format_exc()[-1500:]}
    if isinstance(res, dict) and "error" not in res:
        res["_isolation"] = _self_isolation()
    sys.stdout.write(json.dumps(res, ensure_ascii=False))
