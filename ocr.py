"""Isolated OCR for Cleanroom Twin v2.2.

Runs ONLY on the untrusted-sandbox Sprite, inside the per-job temporary directory
that sandbox_worker.py deletes right after extraction. Uses poppler (pdftoppm,
pdfimages) and Tesseract. cleanroom-home never imports this module.
"""
import io
import os
import re
import shutil
import subprocess
import time

OCR_LANGS = os.environ.get("OCR_LANGS", "eng+spa+fra+deu")
OCR_PAGE_TIMEOUT_S = float(os.environ.get("OCR_PAGE_TIMEOUT_S", "12"))
OCR_MAX_PAGES = int(os.environ.get("OCR_MAX_PAGES", "3"))
OCR_DPI = int(os.environ.get("OCR_DPI", "150"))
LOW_TEXT_CHARS = 80
IMAGE_EXTS = {".png": "png", ".jpg": "jpeg", ".jpeg": "jpeg", ".webp": "webp"}


def image_kind(data):
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


def available():
    return {"tesseract": shutil.which("tesseract"), "pdftoppm": shutil.which("pdftoppm"),
            "pdfimages": shutil.which("pdfimages")}


def tesseract_version():
    try:
        p = subprocess.run(["tesseract", "--version"], capture_output=True, timeout=10)
        return (p.stdout or p.stderr).decode("utf-8", "replace").splitlines()[0].strip()
    except Exception:
        return None


def _run(cmd, timeout):
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr, int((time.time() - t0) * 1000), False
    except subprocess.TimeoutExpired as e:
        return None, e.stdout or b"", b"timeout", int((time.time() - t0) * 1000), True


def ocr_image(path, timeout=OCR_PAGE_TIMEOUT_S):
    rc, out, err, ms, timed_out = _run(["tesseract", path, "stdout", "-l", OCR_LANGS, "--psm", "3"], timeout)
    text = out.decode("utf-8", "replace") if rc == 0 else ""
    text = re.sub(r"[ \t]+", " ", text)
    text = "\n".join(ln.strip() for ln in text.splitlines() if ln.strip())
    return text, {"ms": ms, "ok": rc == 0, "timed_out": timed_out,
                  "error": None if rc == 0 else err.decode("utf-8", "replace")[:200]}


def prepare_image(path, data, workdir):
    """Tesseract reads PNG/JPEG directly; convert WEBP (or anything else) to PNG via Pillow."""
    kind = image_kind(data)
    if kind in ("png", "jpeg"):
        p = os.path.join(workdir, "upload." + ("png" if kind == "png" else "jpg"))
        with open(p, "wb") as fh:
            fh.write(data)
        return p, kind
    from PIL import Image
    img = Image.open(io.BytesIO(data))
    img.load()
    p = os.path.join(workdir, "upload-converted.png")
    img.convert("RGB").save(p, "PNG")
    return p, kind or (img.format or "image").lower()


def pdf_embedded_images(path, data):
    """Count embedded raster images: pdfimages -list, falling back to pypdf page.images."""
    count, detail = 0, []
    if shutil.which("pdfimages"):
        rc, out, err, ms, to = _run(["pdfimages", "-list", path], 10)
        if rc == 0:
            for ln in out.decode("utf-8", "replace").splitlines():
                parts = ln.split()
                if len(parts) >= 4 and parts[0].isdigit() and parts[1].isdigit() and parts[2] in ("image", "stencil", "mask", "smask"):
                    if parts[2] == "image":
                        count += 1
                        detail.append({"page": int(parts[0]), "width": parts[3], "height": parts[4] if len(parts) > 4 else None})
            return count, detail, "pdfimages -list"
    try:
        import pypdf
        reader = pypdf.PdfReader(io.BytesIO(data), strict=False)
        for i, page in enumerate(reader.pages[:OCR_MAX_PAGES], 1):
            try:
                for im in page.images:
                    count += 1
                    detail.append({"page": i, "name": im.name})
            except Exception:
                pass
        return count, detail, "pypdf page.images"
    except Exception:
        return 0, [], "unavailable"


def render_pdf_pages(path, workdir, max_pages=OCR_MAX_PAGES):
    prefix = os.path.join(workdir, "ocr-page")
    rc, out, err, ms, to = _run(["pdftoppm", "-png", "-r", str(OCR_DPI), "-f", "1", "-l", str(max_pages), path, prefix], 30)
    pages = sorted(os.path.join(workdir, f) for f in os.listdir(workdir)
                   if f.startswith("ocr-page") and f.endswith(".png"))
    return pages, {"ms": ms, "ok": rc == 0, "error": None if rc == 0 else err.decode("utf-8", "replace")[:200]}


_WORD = re.compile(r"[\w@./-]{2,}", re.UNICODE)


def _norm_tokens(s):
    return [t.strip("./-").lower() for t in _WORD.findall(s or "") if t.strip("./-")]


def ocr_only_lines(ocr_text, text_layer):
    """Lines whose words are mostly absent from the PDF text layer (visible + hidden + metadata)."""
    known = set(_norm_tokens(text_layer))
    out = []
    for ln in (ocr_text or "").splitlines():
        toks = _norm_tokens(ln)
        alpha = [t for t in toks if re.search(r"[a-z]", t)]
        if len(alpha) < 2:
            continue
        missing = [t for t in toks if t not in known]
        if len(missing) / max(1, len(toks)) >= 0.5:
            out.append(ln.strip())
    return out
