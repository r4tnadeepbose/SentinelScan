"""Automated security assessment report generation (PDF + standalone HTML).

Used by both the web UI (run.py) and the CLI (`--format pdf|html`).
Input is the normalised report dict produced by scanforge.cli.to_json().

Design notes (readability fixes):
- Findings text is de-duplicated (scanner title/message are often identical)
  and truncated for the printed report; full text remains in JSON/SARIF.
- File paths are shown relative to the scanned project (no temp abs paths).
- Secret-looking values in messages are redacted in PDF/HTML output.
- Standards are shown compactly: OWASP A-code, CWE id, ASVS v5.0.0 id+level,
  WSTG v4.2 test id, MITRE technique codes.
"""
from __future__ import annotations

import html
import io
import re
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
SEV_HEX = {
    "CRITICAL": "#7f1d1d",
    "HIGH": "#dc2626",
    "MEDIUM": "#d97706",
    "LOW": "#2563eb",
    "INFO": "#6b7280",
    "UNKNOWN": "#9ca3af",
}
SEV_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "UNKNOWN": 0}
PALETTE = ["#2563eb", "#7c3aed", "#059669", "#dc2626", "#d97706",
           "#0891b2", "#4f46e5", "#16a34a", "#ea580c", "#64748b"]


def _esc(text: Any) -> str:
    s = str(text if text is not None else "")
    repl = {
        "\u2014": "-", "\u2013": "-", "\u2012": "-", "\u2212": "-",
        "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
        "\u2022": "-", "\u2026": "...", "\u00a0": " ", "\u200b": "", "\u00b7": "-",
        "\u2192": "->", "\u2713": "OK", "\u2717": "X", "\r": "",
    }
    for k, v in repl.items():
        s = s.replace(k, v)
    s = "".join(ch for ch in s if ch in ("\n", "\t") or ord(ch) >= 32)
    return html.escape(s, quote=False)


def overall_risk(sev: dict[str, int]) -> tuple[str, str]:
    c, h, m = sev.get("CRITICAL", 0), sev.get("HIGH", 0), sev.get("MEDIUM", 0)
    if c > 0:
        return "CRITICAL", "Immediate remediation required. Critical-severity findings are present."
    if h >= 10:
        return "CRITICAL", "Immediate remediation required. A high volume of High-severity findings indicates critical risk."
    if h > 0 or m >= 10:
        return "HIGH", "High-priority remediation required before release."
    if m > 0:
        return "MEDIUM", "Medium-risk findings should be scheduled for remediation."
    if sev.get("LOW", 0) > 0:
        return "LOW", "Only low/informational findings were identified."
    return "LOW", "No findings were identified by the enabled scanners."


def _counts(findings: list[dict], key: str) -> list[tuple[str, int]]:
    def text(f):
        v = f.get(key) or "Unknown"
        if isinstance(v, list):
            return ", ".join(v) if v else "Unknown"
        return str(v)
    return Counter(text(f) for f in findings).most_common()


def _top(findings: list[dict], key: str, n: int = 10, truncate: int = 60):
    out = []
    for k, v in _counts(findings, key)[:n]:
        out.append(((k[:truncate] + "...") if len(k) > truncate else k, v))
    return out


def _collapse(text: Any) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()


def _truncate(text: str, n: int) -> str:
    text = _collapse(text)
    if len(text) <= n:
        return text
    cut = text[:n - 1]
    return cut.rsplit(" ", 1)[0] + "..."


_SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN[A-Z ]*PRIVATE KEY-----.*-----END[A-Z ]*PRIVATE KEY-----", re.S), "[PRIVATE KEY REDACTED]"),
    (re.compile(r"(i)\b(password|passwd|pwd|secret|token|api[_-]key|access[_-]key|client[_-]secret)(\s*[:=]\s*)([\"'])[^\s\"',;]+(:[\"'])"), r"\1\2\3***\3"),
    (re.compile(r"sk_(:test|live)_[A-Za-z0-9_\-]+"), "sk_***"),
    (re.compile(r"ghp_[A-Za-z0-9]+"), "ghp_***"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AKIA***"),
    (re.compile(r"AIza[0-9A-Za-z_\-]{10,}"), "AIza***"),
    (re.compile(r"https://hooks\.slack\.com/services/[^\s\"']+"), "https://hooks.slack.com/services/***"),
    (re.compile(r"(i)bearer\s+[A-Za-z0-9_\-\.=]+"), "Bearer ***"),
    (re.compile(r"://[^/\s:@]+:[^/\s:@]+@"), "://***:***@"),
]


def _redact(text: str, finding: dict | None = None) -> str:
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    f = finding or {}
    tool = str(f.get("tool") or "").lower()
    cat = str(f.get("category") or "").lower()
    if tool in ("gitleaks", "trufflehog") or cat == "secrets":
        out = re.sub(r"\b[A-Za-z0-9_\-]{24,}\b", lambda m: m.group(0)[:4] + "***", out)
    return out


def _short_text(f: dict, limit: int = 320) -> str:
    title = _collapse(f.get("title") or f.get("rule_id") or "Finding")
    msg = _collapse(f.get("message") or "")
    if msg and title and msg.lower() == title.lower():
        text = title
    elif msg and title and msg.lower().startswith(title.lower()):
        text = msg
    elif msg and title:
        text = f"{title}  -  {msg}"
    else:
        text = title or msg
    return _truncate(_redact(text, f), limit)


def _display_path(f: dict) -> str:
    raw = str(f.get("file_path") or "").replace("\\", "/")
    suffix = f":{f['line']}" if f.get("line") else ""
    if "/project/" in raw:
        raw = raw.split("/project/")[-1]
    raw = raw.lstrip("/")
    # Absolute windows/unix path without /project/: keep last two segments.
    m = re.match(r"^[A-Za-z]:/", raw)
    if m or raw.startswith("Users/") or "/Users/" in raw:
        parts = [p for p in raw.split("/") if p]
        raw = "/".join(parts[-3:])
    if len(raw) > 48:
        parts = raw.split("/")
        raw = ".../" + "/".join(parts[-2:]) if len(parts) >= 2 else raw[:24] + "..." + raw[-24:]
    return _redact(raw + suffix, f)


def _sorted_findings(findings: list[dict]) -> list[dict]:
    return sorted(
        findings,
        key=lambda f: (
            -SEV_RANK.get(str(f.get("severity") or "UNKNOWN").upper(), 0),
            str(f.get("tool") or ""),
            str(f.get("file_path") or ""),
            int(f.get("line") or 0),
        ),
    )


def _compact_standards(f: dict) -> str:
    """Return HTML (with <b>/<br/>) compact standards string."""
    parts: list[tuple[str, str]] = []

    owasp = str(f.get("owasp_id") or "")
    if not owasp:
        m = re.match(r"\s*(A\d{2})\b", str(f.get("owasp_top10") or ""))
        owasp = m.group(1) if m else ""
    if owasp:
        parts.append(("OWASP", owasp))

    cwe_text = " ".join([str(f.get("cwe") or ""), " ".join(f.get("cwe_ids") or [])])
    m = re.search(r"CWE-\d+", cwe_text)
    if m:
        parts.append(("CWE", m.group(0)))

    if f.get("asvs_id"):
        parts.append(("ASVS", f"{f['asvs_id']} ({f.get('asvs_level') or ''})".strip()))
    elif f.get("asvs"):
        parts.append(("ASVS", _truncate(str(f["asvs"]), 64)))

    wstg = str(f.get("wstg") or "")
    if wstg:
        m = re.search(r"\b(ATHZ|ATHN|SESS|INPV|CONF|INFO|CRYP|BUSL|ERRH|CLNT|APIT)-\d+(:\.\d+)", wstg)
        if m:
            parts.append(("WSTG", "WSTG-" + m.group(0)))
        elif wstg.startswith("WSTG-"):
            parts.append(("WSTG", re.split(r"[\s/]", wstg)[0]))
        else:
            parts.append(("WSTG", _truncate(wstg, 40)))

    mitre_codes: list[str] = []
    for item in f.get("mitre_attack") or []:
        m = re.search(r"\bT\d{4}(:\.\d{3})\b", str(item))
        if m and m.group(0) not in mitre_codes:
            mitre_codes.append(m.group(0))
    if mitre_codes:
        parts.append(("MITRE", ", ".join(mitre_codes)))

    masvs = str(f.get("masvs") or "")
    if masvs:
        parts.append(("MASVS", _truncate(masvs.split("/")[0].strip(), 28)))

    if not parts:
        return " - "
    return "<br/>".join(f"<b>{_esc(label)}</b> {_esc(val)}" for label, val in parts)


# ---------------------------------------------------------------- PIL charts
_FONT_CANDIDATES = [
    r"C:\Windows\Fonts\arial.ttf",
    r"C:\Windows\Fonts\segoeui.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
]


def _font(size: int):
    from PIL import ImageFont
    for path in _FONT_CANDIDATES:
        if Path(path).exists():
            try:
                return ImageFont.truetype(path, size)
            except Exception:
                continue
    try:
        return ImageFont.load_default(size)
    except Exception:
        return ImageFont.load_default()


def _pie_png(labels: list[str], values: list[int]) -> io.BytesIO | None:
    pairs = [(l, v) for l, v in zip(labels, values) if v > 0]
    if not pairs:
        return None
    try:
        from PIL import Image, ImageDraw
    except Exception:
        return None
    S = 2
    W, H = 1000, 440
    img = Image.new("RGB", (W * S, H * S), "white")
    d = ImageDraw.Draw(img)
    font = _font(30 * S)
    total = sum(v for _, v in pairs)
    x0, y0, x1, y1 = 30 * S, 30 * S, 380 * S, 380 * S
    start = -90.0
    for i, (label, val) in enumerate(pairs):
        sweep = 360 * val / total
        col = SEV_HEX.get(label, PALETTE[i % len(PALETTE)])
        d.pieslice([x0, y0, x1, y1], start, start + sweep, fill=col, outline="white", width=4 * S)
        start += sweep
    ly = 36 * S
    for i, (label, val) in enumerate(pairs):
        col = SEV_HEX.get(label, PALETTE[i % len(PALETTE)])
        d.rectangle([420 * S, ly, 462 * S, ly + 30 * S], fill=col)
        pct = int(round(100 * val / total)) if total else 0
        d.text((478 * S, ly + 2 * S), f"{label}: {val} ({pct}%)", fill="#111827", font=font)
        ly += 48 * S
    buf = io.BytesIO()
    img.resize((W, H)).save(buf, format="PNG")
    buf.seek(0)
    return buf


def _hbar_png(pairs: list[tuple[str, int]]) -> io.BytesIO | None:
    pairs = [(l, v) for l, v in pairs if v > 0]
    if not pairs:
        return None
    try:
        from PIL import Image, ImageDraw
    except Exception:
        return None
    S = 2
    row_h = 58
    H = max(150, 30 + len(pairs) * row_h)
    # measure labels first to reserve enough left column
    tmp = Image.new("RGB", (10, 10), "white")
    td = ImageDraw.Draw(tmp)
    font = _font(24 * S)
    value_font = _font(24 * S)
    labels = [str(label) for label, _ in pairs]
    max_label_w = 0
    for txt in labels:
        bbox = td.textbbox((0, 0), txt, font=font)
        max_label_w = max(max_label_w, bbox[2] - bbox[0])

    left_pad = 16 * S
    label_gap = 20 * S          # gap between label end and bar start
    bar_h = 30 * S
    value_gap = 14 * S
    right_pad = 80 * S          # room for value text
    chart_w = 520 * S
    label_w = left_pad + max_label_w + label_gap
    W = label_w + chart_w + right_pad
    # keep within reasonable width for PDF embedding
    max_W = 1400
    if W > max_W * S:
        # shrink chart area if labels are extremely long
        chart_w = max(260 * S, max_W * S - label_w - right_pad)
        W = label_w + chart_w + right_pad

    img = Image.new("RGB", (W, H * S), "white")
    d = ImageDraw.Draw(img)
    mx = max(v for _, v in pairs) or 1
    y = 16 * S
    for i, (label, val) in enumerate(pairs):
        col = PALETTE[i % len(PALETTE)]
        txt = str(label)
        # draw label right-aligned into label column (no overlap with bars)
        bbox = d.textbbox((0, 0), txt, font=font)
        tw = bbox[2] - bbox[0]
        tx = label_w - label_gap - tw
        if tx < left_pad:
            tx = left_pad
        d.text((tx, y + 8 * S), txt, fill="#111827", font=font)
        bw = max(int(chart_w * val / mx), 6 * S)
        d.rectangle([label_w, y, label_w + bw, y + bar_h], fill=col)
        d.text((label_w + bw + value_gap, y + 6 * S), str(val), fill="#111827", font=value_font)
        y += row_h * S
    buf = io.BytesIO()
    out_w = min(W, 1400)
    out_h = max(1, int(H * (out_w / W)))
    img.resize((out_w, out_h), Image.LANCZOS).save(buf, format="PNG")
    buf.seek(0)
    return buf


def _vbar_png(pairs: list[tuple[str, int]]) -> io.BytesIO | None:
    pairs = [(str(l), int(v)) for l, v in pairs if int(v) > 0]
    if not pairs:
        return None
    try:
        from PIL import Image, ImageDraw
    except Exception:
        return None
    S = 2
    n = len(pairs)
    font = _font(22 * S)
    value_font = _font(22 * S)
    # measure label heights/widths
    tmp = Image.new("RGB", (10, 10), "white")
    td = ImageDraw.Draw(tmp)
    labels = []
    for l, _ in pairs:
        txt = str(l)
        if len(txt) > 22:
            txt = txt[:20] + "..."
        labels.append(txt)
    max_label_w = max((td.textbbox((0, 0), t, font=font)[2] - td.textbbox((0, 0), t, font=font)[0]) for t in labels)
    label_h = max((td.textbbox((0, 0), t, font=font)[3] - td.textbbox((0, 0), t, font=font)[1]) for t in labels)

    left_pad = 60 * S
    right_pad = 24 * S
    top_pad = 34 * S
    bottom_pad = 16 * S
    chart_h = 210 * S
    gap = 22 * S
    min_bar_w = 48 * S
    # bar width adapts to label width but stays reasonable
    bar_w = max(min_bar_w, min(96 * S, max_label_w + 14 * S))
    W = left_pad + n * bar_w + max(0, n - 1) * gap + right_pad
    # label area: rotate labels if they are wider than slot
    rotate = max_label_w > (bar_w + gap - 8 * S)
    label_area_h = (max_label_w + 20 * S) if rotate else (label_h + 20 * S)
    H = top_pad + chart_h + label_area_h + bottom_pad

    img = Image.new("RGBA", (W, H), "white")
    d = ImageDraw.Draw(img)
    mx = max(v for _, v in pairs) or 1

    # y-axis gridlines / ticks
    ticks = 4
    for t in range(ticks + 1):
        val = mx * t / ticks
        y = top_pad + chart_h - int(chart_h * t / ticks)
        d.line([(left_pad - 8 * S, y), (W - right_pad, y)], fill="#e5e7eb", width=2)
        txt = str(int(round(val)))
        bbox = d.textbbox((0, 0), txt, font=font)
        tw = bbox[2] - bbox[0]
        th = bbox[3] - bbox[1]
        d.text((left_pad - 14 * S - tw, y - th / 2), txt, fill="#6b7280", font=font)
    # axis line
    d.line([(left_pad - 2 * S, top_pad), (left_pad - 2 * S, top_pad + chart_h)], fill="#9ca3af", width=2)
    d.line([(left_pad - 2 * S, top_pad + chart_h), (W - right_pad, top_pad + chart_h)], fill="#9ca3af", width=2)

    for i, ((_, val), label) in enumerate(zip(pairs, labels)):
        col = PALETTE[i % len(PALETTE)]
        x0 = left_pad + i * (bar_w + gap)
        bh = max(int(chart_h * val / mx), 4 * S)
        y0 = top_pad + chart_h - bh
        y1 = top_pad + chart_h
        d.rectangle([x0, y0, x0 + bar_w, y1], fill=col)
        # value on top
        vtxt = str(val)
        vb = d.textbbox((0, 0), vtxt, font=value_font)
        vw = vb[2] - vb[0]
        vh = vb[3] - vb[1]
        d.text((x0 + (bar_w - vw) / 2, y0 - vh - 6 * S), vtxt, fill="#111827", font=value_font)
        # x label
        lb = d.textbbox((0, 0), label, font=font)
        lw = lb[2] - lb[0]
        lh = lb[3] - lb[1]
        if rotate:
            txt_img = Image.new("RGBA", (lw + 4 * S, lh + 4 * S), (255, 255, 255, 0))
            td2 = ImageDraw.Draw(txt_img)
            td2.text((0, 0), label, fill="#111827", font=font)
            txt_img = txt_img.rotate(35, expand=1)
            tx = x0 + max(0, (bar_w - txt_img.size[0]) // 2)
            ty = top_pad + chart_h + 10 * S
            img.paste(txt_img, (int(tx), int(ty)), txt_img)
        else:
            tx = x0 + (bar_w - lw) / 2
            ty = top_pad + chart_h + 10 * S
            d.text((tx, ty), label, fill="#111827", font=font)

    # flatten alpha for PNG save
    out = Image.new("RGB", img.size, "white")
    out.paste(img, mask=img.split()[-1])
    buf = io.BytesIO()
    # scale down for PDF
    max_w = 1400
    if out.size[0] > max_w:
        new_h = max(1, int(out.size[1] * (max_w / out.size[0])))
        out = out.resize((max_w, new_h), Image.LANCZOS)
    out.save(buf, format="PNG")
    buf.seek(0)
    return buf


def _img_flowable(buf: io.BytesIO, width_mm: float, mm):
    from PIL import Image as PILImage
    from reportlab.platypus import Image
    w, h = PILImage.open(buf).size
    buf.seek(0)
    width = width_mm * mm
    return Image(buf, width=width, height=width * h / w)


def _remediation(findings: list[dict]) -> list[tuple[str, str]]:
    hay = " ".join(
        f"{f.get('title','')} {f.get('message','')} {f.get('rule_id','')} {f.get('category','')}".lower()
        for f in findings)
    cats = {str(f.get("category", "")).lower() for f in findings}
    recs: list[tuple[str, str]] = []
    if "secret" in cats or "secret" in hay or "token" in hay or "password" in hay or "api key" in hay:
        recs.append(("Secrets & credentials (immediate)",
                     "Revoke and rotate every exposed key/password/token now, purge it from git history, "
                     "move secrets to a vault/environment variables, and enable pre-commit secret scanning (Gitleaks/TruffleHog)."))
    if any(k in hay for k in ("sql", "injection", "xss", "shell=true", "eval", "command injection")):
        recs.append(("Injection flaws (immediate)",
                     "Use parameterised queries/ORM for SQL, encode output for XSS, never pass user input to shell=True/eval(), "
                     "and validate/allowlist all inputs on the server side."))
    if any(k in hay for k in ("public", "0.0.0.0", "iam", "privilege", "access control", "security group")):
        recs.append(("Cloud / IaC exposure (immediate)",
                     "Block public S3 access, restrict security groups (no 0.0.0.0/0 to admin ports), apply least-privilege IAM "
                     "(no '*' actions/resources), enable encryption, logging and versioning."))
    if any(k in hay for k in ("pickle", "deserial", "yaml")):
        recs.append(("Unsafe deserialization",
                     "Replace pickle/unsafe YAML with JSON and safe loaders; never deserialize untrusted data."))
    if any(k in hay for k in ("md5", "sha1", "weak crypto", "crypto")):
        recs.append(("Weak cryptography",
                     "Use strong algorithms (AES-GCM, Argon2/bcrypt for passwords, TLS 1.2+); remove MD5/SHA1 for security purposes."))
    if any(k in hay for k in ("root", "privileged", "container")):
        recs.append(("Container hardening",
                     "Run as a non-root user, drop capabilities, set readOnlyRootFilesystem, pin images by digest, and add healthchecks."))
    if not recs:
        recs.append(("General hardening",
                     "Review findings, patch vulnerable dependencies, enable logging/monitoring, and re-scan after fixes."))
    recs.append(("Verify & re-scan",
                 "Fix Critical/High first, then re-run SentinelScan (python -m scanforge scan <folder> --format pdf) "
                 "to confirm remediation and produce an updated report for CI/CD gating."))
    return recs


def _strip_common_prefix(findings: list[dict], report: dict) -> None:
    """Make file paths relative/readable (strip absolute scan root / temp dirs)."""
    raw_paths = [str(f.get("file_path") or "").replace("\\", "/") for f in findings if f.get("file_path")]
    if not raw_paths:
        return
    # If paths contain /project/ (web temp scan), strip up to it
    if any("/project/" in p for p in raw_paths):
        for f in findings:
            p = str(f.get("file_path") or "").replace("\\", "/")
            if "/project/" in p:
                f["file_path"] = p.split("/project/", 1)[-1]
        return
    # Try stripping the report target path if it looks like an absolute prefix
    target = str(report.get("target") or "").replace("\\", "/").rstrip("/")
    if target and any(p.startswith(target) for p in raw_paths):
        prefix = target + "/"
        for f in findings:
            p = str(f.get("file_path") or "").replace("\\", "/")
            if p.startswith(prefix):
                f["file_path"] = p[len(prefix):]
            elif p == target:
                f["file_path"] = Path(p).name
        return
    # Fallback: common prefix
    split = [p.split("/") for p in raw_paths]
    if len(split) < 1:
        return
    common = split[0]
    for parts in split[1:]:
        i = 0
        while i < len(common) and i < len(parts) and common[i] == parts[i]:
            i += 1
        common = common[:i]
    # only strip if it looks like an absolute/root prefix (has drive or is long) and leaves >=1 segment
    if len(common) >= 2 and len(common) < len(split[0]):
        prefix = "/".join(common) + "/"
        for f in findings:
            p = str(f.get("file_path") or "").replace("\\", "/")
            if p.startswith(prefix):
                f["file_path"] = p[len(prefix):]


def _score_grade(sev: dict) -> tuple[int, str]:
    c = int(sev.get("CRITICAL", 0) or 0)
    h = int(sev.get("HIGH", 0) or 0)
    m = int(sev.get("MEDIUM", 0) or 0)
    l = int(sev.get("LOW", 0) or 0)
    i = int(sev.get("INFO", 0) or 0)
    penalty = c * 15 + h * 8 + m * 3 + l * 1 + i * 0.2
    score = max(0, min(100, int(round(100 - penalty))))
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    return score, grade


_OWASP_2021_TO_2025 = {
    "A01:2021 - Broken Access Control": "A01:2025 - Broken Access Control",
    "A02:2021 - Cryptographic Failures": "A04:2025 - Cryptographic Failures",
    "A03:2021 - Injection": "A05:2025 - Injection",
    "A04:2021 - Insecure Design": "A06:2025 - Insecure Design",
    "A05:2021 - Security Misconfiguration": "A02:2025 - Security Misconfiguration",
    "A06:2021 - Vulnerable and Outdated Components": "A03:2025 - Software Supply Chain Failures",
    "A07:2021 - Identification and Authentication Failures": "A07:2025 - Authentication Failures",
    "A08:2021 - Software and Data Integrity Failures": "A08:2025 - Software or Data Integrity Failures",
    "A09:2021 - Security Logging and Monitoring Failures": "A09:2025 - Security Logging & Alerting Failures",
    "A10:2021 - Server-Side Request Forgery (SSRF)": "A01:2025 - Broken Access Control",
}

def _normalize_owasp_2025(findings: list[dict]) -> None:
    for f in findings:
        v = str(f.get("owasp_top10") or "")
        if v in _OWASP_2021_TO_2025:
            f["owasp_top10"] = _OWASP_2021_TO_2025[v]
        elif ":2021 -" in v:
            # best-effort: try to re-map using owasp_id if present
            oid = str(f.get("owasp_id") or "")
            m = {
                "A01":"A01:2025 - Broken Access Control","A02":"A04:2025 - Cryptographic Failures","A03":"A05:2025 - Injection",
                "A04":"A06:2025 - Insecure Design","A05":"A02:2025 - Security Misconfiguration","A06":"A03:2025 - Software Supply Chain Failures",
                "A07":"A07:2025 - Authentication Failures","A08":"A08:2025 - Software or Data Integrity Failures","A09":"A09:2025 - Security Logging & Alerting Failures","A10":"A01:2025 - Broken Access Control"
            }
            if oid in m:
                f["owasp_top10"] = m[oid]

def _summary(report: dict) -> dict[str, Any]:
    findings = _sorted_findings(report.get("findings") or [])
    _strip_common_prefix(findings, report)
    _normalize_owasp_2025(findings)
    sev = dict(report.get("severity_summary") or {})
    for s in SEV_ORDER:
        sev.setdefault(s, 0)
    risk, risk_text = overall_risk(sev)
    score, grade = _score_grade(sev)
    tools = report.get("scanner_results") or []
    unique_rule_ids = {str(f.get("rule_id") or f.get("title") or "").strip() for f in findings if str(f.get("rule_id") or f.get("title") or "").strip()}
    return {
        "findings": findings, "sev": sev, "risk": risk, "risk_text": risk_text,
        "score": score, "grade": grade,
        "total": report.get("total_findings", len(findings)),
        "target": (report.get("target_label") or report.get("target") or "Uploaded project"),
        "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "tools": tools,
        "profile": str(report.get("profile") or "full"),
        "history_id": str(report.get("history_id") or ""),
        "scanners_ran": sum(1 for t in tools if str(t.get("status","")).lower() != "skipped"),
        "scanners_total": len(tools),
        "unique_findings": len(unique_rule_ids) or len(findings),
    }


# ---------------------------------------------------------------- PDF
def generate_pdf_bytes(report: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph,
                                    Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle)

    s = _summary(report)
    findings, sev = s["findings"], s["sev"]
    buf = io.BytesIO()
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1x", parent=styles["Title"], fontSize=26, leading=30, textColor=colors.HexColor("#111827"), alignment=TA_LEFT)
    h2 = ParagraphStyle("h2x", parent=styles["Heading1"], fontSize=14, leading=18, textColor=colors.HexColor("#111827"), spaceBefore=12, spaceAfter=8)
    h3 = ParagraphStyle("h3x", parent=styles["Heading2"], fontSize=12, leading=15, textColor=colors.HexColor("#111827"), spaceBefore=10, spaceAfter=6)
    body = ParagraphStyle("bodyx", parent=styles["BodyText"], fontSize=10, leading=14, textColor=colors.HexColor("#374151"))
    body_indent = ParagraphStyle("bodyi", parent=body, leftIndent=14, firstLineIndent=0, spaceAfter=4, bulletIndent=0)
    small = ParagraphStyle("smallx", parent=body, fontSize=7.5, leading=9.5)
    cell = ParagraphStyle("cellx", parent=small, fontSize=8, leading=10)
    cell_white = ParagraphStyle("cellw", parent=cell, textColor=colors.white, fontName="Helvetica-Bold")
    cell_white_big = ParagraphStyle("cellwb", parent=cell_white, fontSize=12, leading=14)
    mono = ParagraphStyle("monox", parent=small, fontName="Courier", fontSize=6.5, leading=8)
    code = ParagraphStyle("codex", parent=small, fontName="Courier", fontSize=6.5, leading=8, backColor=colors.HexColor("#f8fafc"), borderPadding=(4,4,6))
    sev_styles = {
        sev_name: ParagraphStyle(f"sev_{sev_name}", parent=cell, textColor=colors.HexColor(hexcol), fontName="Helvetica-Bold")
        for sev_name, hexcol in SEV_HEX.items()
    }

    def _pdf_text(text) -> str:
        s = str(text if text is not None else "")
        repl = {"\u2014":"-", "\u2013":"-", "\u2012":"-", "\u2212":"-",
                "\u2018":"'", "\u2019":"'", "\u201c":'"', "\u201d":'"',
                "\u2022":"-", "\u2026":"...", "\u00a0":" ", "\u200b":"", "\u00b7":"-",
                "\u2192":"->", "\u2713":"OK", "\u2717":"X"}
        for k, v in repl.items():
            s = s.replace(k, v)
        s = "".join(ch for ch in s if ch in ("\n", "\t") or (31 < ord(ch) < 127) or (160 <= ord(ch) <= 255))
        try:
            s.encode("latin-1")
        except Exception:
            s = s.encode("latin-1", "replace").decode("latin-1")
        return s

    def P(txt, style=body):
        return Paragraph(_esc(_pdf_text(txt)), style)

    def bullet(title, text):
        return Paragraph(f"- <b>{_esc(_pdf_text(title))}:</b> {_esc(_pdf_text(text))}", body_indent)

    def header_footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#6b7280"))
        canvas.drawString(15 * mm, 285 * mm, "SentinelScan  |  Security Assessment Report")
        canvas.drawRightString(195 * mm, 285 * mm, s["date"])
        canvas.drawCentredString(105 * mm, 10 * mm, f"SentinelScan - Confidential (local scan)  |  Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=18 * mm, bottomMargin=15 * mm,
                            title="SentinelScan Security Assessment Report", author="SentinelScan")
    story: list = []
    # Cover banner
    banner = Table(
        [[Paragraph("<b>SentinelScan</b>", ParagraphStyle("bn1", parent=styles["Title"], fontSize=28, leading=32, textColor=colors.white, alignment=TA_LEFT)),
          Paragraph("Automated Security Assessment Report", ParagraphStyle("bn2", parent=body, fontSize=11, leading=14, textColor=colors.HexColor("#bfdbfe"), alignment=TA_LEFT))]],
        colWidths=[220, 290]
    )
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,-1), colors.HexColor("#111827")),
        ("LEFTPADDING", (0,0), (-1,-1), 14), ("RIGHTPADDING", (0,0), (-1,-1), 14),
        ("TOPPADDING", (0,0), (-1,-1), 14), ("BOTTOMPADDING", (0,0), (-1,-1), 14),
        ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
        ("ROUNDEDCORNERS", [6,6,6,6]),
    ]))
    story.append(banner)
    story.append(Spacer(1, 10))

    risk_col = {"CRITICAL": "#7f1d1d", "HIGH": "#dc2626", "MEDIUM": "#d97706", "LOW": "#16a34a"}.get(s["risk"], "#374151")
    score = s.get("score", 0)
    grade = s.get("grade", "-")
    grade_col = "#16a34a" if score >= 75 else "#d97706" if score >= 60 else "#dc2626"
    if score < 40:
        grade_col = "#7f1d1d"

    # Big score/grade visual
    score_style = ParagraphStyle("scorebig", parent=styles["Title"], fontSize=34, leading=38, textColor=colors.HexColor(grade_col), alignment=TA_CENTER, spaceAfter=0)
    score_label = ParagraphStyle("scorelbl", parent=body, fontSize=9, leading=11, textColor=colors.HexColor("#6b7280"), alignment=TA_CENTER)
    grade_style = ParagraphStyle("gradebig", parent=styles["Title"], fontSize=44, leading=48, textColor=colors.white, alignment=TA_CENTER, spaceAfter=0)
    grade_label = ParagraphStyle("gradelbl", parent=body, fontSize=9, leading=11, textColor=colors.HexColor("#fde68a"), alignment=TA_CENTER)
    score_card = Table([[
        [Paragraph(f"<b>{score}/100</b>", score_style), Paragraph(f"{_esc(_pdf_text(s['risk']))}", score_label)],
        [Paragraph(f"<b>{_esc(_pdf_text(str(grade)))}</b>", grade_style), Paragraph("SECURITY GRADE", grade_label)],
    ]], colWidths=[340, 170])
    score_card.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (0,0), colors.HexColor("#f9fafb")),
        ("BACKGROUND", (1,0), (1,0), colors.HexColor(grade_col)),
        ("BOX", (0,0), (-1,-1), 1, colors.HexColor("#d1d5db")),
        ("INNERGRID", (0,0), (-1,-1), 1, colors.HexColor("#d1d5db")),
        ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
        ("ALIGN", (0,0), (-1,-1), "CENTER"),
        ("TOPPADDING", (0,0), (-1,-1), 14),
        ("BOTTOMPADDING", (0,0), (-1,-1), 14),
        ("LEFTPADDING", (0,0), (-1,-1), 10),
        ("RIGHTPADDING", (0,0), (-1,-1), 10),
    ]))
    story.append(score_card)
    story.append(Spacer(1, 10))

    scanner_names = ", ".join([str(x.get('tool','')) for x in (s.get('tools') or []) if x.get('tool')]) or "N/A"
    info_data = [
        [Paragraph("<b>Target</b>", cell), Paragraph(_esc(_pdf_text(s["target"])), cell)],
        [Paragraph("<b>Generated</b>", cell), Paragraph(_esc(_pdf_text(s["date"])), cell)],
        [Paragraph("<b>Scan profile</b>", cell), Paragraph(_esc(_pdf_text(s.get("profile","full"))), cell)],
        [Paragraph("<b>Scanners</b>", cell), Paragraph(_esc(_pdf_text(f"{s.get('scanners_ran',0)}/{s.get('scanners_total',0)} ran")) + "<br/>" + _esc(_pdf_text(scanner_names)), cell)],
        [Paragraph("<b>Standards (latest)</b>", cell), Paragraph(_esc(_pdf_text("OWASP Top 10:2025, ASVS v5.0.0, OWASP WSTG v4.2, MITRE ATT&CK, CWE, OWASP MASVS v2")), cell)],
        [Paragraph("<b>Overall Risk</b>", cell_white), Paragraph(f"<b>{_esc(_pdf_text(s['risk']))}</b>  |  Score: <b>{score}/100</b>  |  Grade: <b>{_esc(_pdf_text(str(grade)))}</b>", cell_white)],
        [Paragraph("<b>Executive Summary</b>", cell), Paragraph(_esc(_pdf_text(s["risk_text"])) + f"<br/>Unique findings: <b>{s.get('unique_findings', s['total'])}</b>. Total findings: <b>{s['total']}</b>. Remediation status (this scan): <b>{s['total']} New</b>, 0 Persisting, 0 Confirmed Fixed.", cell)],
    ]
    info = Table(info_data, colWidths=[110, 400])
    info.setStyle(TableStyle([
        ("BACKGROUND", (0, 5), (-1, 5), colors.HexColor(risk_col)),
        ("TEXTCOLOR", (0, 5), (-1, 5), colors.white),
        ("BACKGROUND", (0, 6), (-1, 6), colors.HexColor("#fef2f2" if s["risk"] in ("CRITICAL", "HIGH") else "#f0fdf4")),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor(risk_col)),
        ("INNERGRID", (0, 0), (-1, -1), .5, colors.HexColor("#e5e7eb")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(info)
    story.append(Spacer(1, 8))

    # Key-number strip
    stat_style_label = ParagraphStyle("statl", parent=cell, alignment=TA_CENTER, textColor=colors.HexColor("#6b7280"), fontName="Helvetica-Bold", fontSize=8)
    stat_style_val = ParagraphStyle("statv", parent=cell, alignment=TA_CENTER, fontSize=18, leading=20, fontName="Helvetica-Bold")
    def stat_val(label, value, hexcol):
        st = ParagraphStyle(f"statv_{label}", parent=stat_style_val, textColor=colors.HexColor(hexcol))
        return Paragraph(_esc(value), st)
    stat_data = [
        [Paragraph("TOTAL", stat_style_label), Paragraph("CRITICAL", stat_style_label),
         Paragraph("HIGH", stat_style_label), Paragraph("MEDIUM", stat_style_label),
         Paragraph("LOW / INFO", stat_style_label), Paragraph("UNKNOWN", stat_style_label)],
        [stat_val("TOTAL", s["total"], "#111827"), stat_val("CRITICAL", sev.get("CRITICAL", 0), SEV_HEX["CRITICAL"]),
         stat_val("HIGH", sev.get("HIGH", 0), SEV_HEX["HIGH"]), stat_val("MEDIUM", sev.get("MEDIUM", 0), SEV_HEX["MEDIUM"]),
         stat_val("LOW", sev.get("LOW", 0) + sev.get("INFO", 0), "#374151"),
         stat_val("UNKNOWN", sev.get("UNKNOWN", 0), "#6b7280")],
    ]
    stat_table = Table(stat_data, colWidths=[85] * 6)
    stat_table.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), .7, colors.HexColor("#e5e7eb")),
        ("INNERGRID", (0, 0), (-1, -1), .5, colors.HexColor("#e5e7eb")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f9fafb")),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(stat_table)

    story.append(P("1. Executive Summary", h2))
    story.append(P(f"SentinelScan assessed \"{s['target']}\" using the enabled scanners. A total of {s['total']} finding(s) were identified: "
                   f"{sev.get('CRITICAL',0)} Critical, {sev.get('HIGH',0)} High, {sev.get('MEDIUM',0)} Medium, "
                   f"{sev.get('LOW',0)} Low, {sev.get('INFO',0)} Informational and {sev.get('UNKNOWN',0)} Unknown. "
                   f"The overall risk rating is {s['risk']}. {s['risk_text']}", body))
    story.append(P("Recommendations (priority order):", h3))
    for title, text in _remediation(findings):
        story.append(bullet(title, text))
    story.append(P("Standards mapping applied to every finding where applicable: OWASP Top 10:2025, CWE, MITRE ATT&CK, "
                   "OWASP ASVS 5.0.0 (L1-L3), OWASP WSTG v4.2 and OWASP MASVS. Vulnerability intelligence sources supported by "
                   "SentinelScan: CVE List V5, NVD API 2.0 (CVSS/CWE/CPE), OSV (package advisories, incl. non-CVE), CISA KEV "
                   "and FIRST EPSS (see: python -m scanforge intel lookup --cve CVE-YYYY-NNNN).", body))

    story.append(P("2. Summary Dashboard", h2))
    sev_data = [[Paragraph("<b>Severity</b>", cell_white), Paragraph("<b>Count</b>", cell_white)]]
    for k in SEV_ORDER:
        sev_data.append([Paragraph(f"<b>{k}</b>", sev_styles[k]), Paragraph(str(sev.get(k, 0)), cell)])
    sev_data.append([Paragraph("<b>Total</b>", cell), Paragraph(f"<b>{s['total']}</b>", cell)])
    sev_t = Table(sev_data, colWidths=[110, 70])
    sev_t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                               ("ROWBACKGROUNDS", (0, 1), (-1, -2), [colors.white, colors.HexColor("#f9fafb")]),
                               ("BACKGROUND", (0, -1), (-1, -1), colors.HexColor("#eef2ff")),
                               ("GRID", (0, 0), (-1, -1), .5, colors.HexColor("#e5e7eb")),
                               ("LEFTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))

    tool_rows = [[Paragraph("<b>Tool</b>", cell_white), Paragraph("<b>Status</b>", cell_white), Paragraph("<b>Findings</b>", cell_white)]]
    for r in s["tools"]:
        tool_rows.append([Paragraph(_esc(str(r.get("tool", ""))), cell),
                          Paragraph(_esc(str(r.get("status", ""))), cell),
                          Paragraph(_esc(str(r.get("findings_count", 0))), cell)])
    if not s["tools"]:
        tool_rows.append([Paragraph("No scanner results", cell), Paragraph("-", cell), Paragraph("0", cell)])
    tool_t = Table(tool_rows, colWidths=[100, 80, 70])
    tool_t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
                                ("GRID", (0, 0), (-1, -1), .5, colors.HexColor("#e5e7eb")),
                                ("LEFTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))

    side = Table([[sev_t, tool_t]], colWidths=[190, 260])
    side.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"),
                              ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                              ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
    story.append(side)

    pie = _pie_png(SEV_ORDER, [sev.get(k, 0) for k in SEV_ORDER])
    if pie:
        story.append(P("Severity Distribution", h3))
        story.append(_img_flowable(pie, 120, mm))
    tool_pairs = [(str(r.get("tool", "")), int(r.get("findings_count", 0) or 0)) for r in s["tools"]]
    tool_pairs = [(a, b) for a, b in tool_pairs if b > 0]
    if tool_pairs:
        story.append(P("Findings by Tool", h3))
        buf_img = _vbar_png(tool_pairs)
        if buf_img:
            story.append(_img_flowable(buf_img, 120, mm))
    cat_pairs = [(k,v) for k,v in _top(findings, "category", 8) if str(k).lower() != "unknown"]
    if cat_pairs:
        story.append(P("Findings by Category", h3))
        buf_img = _vbar_png(cat_pairs)
        if buf_img:
            story.append(_img_flowable(buf_img, 120, mm))

    owasp_pairs = [(k, v) for k, v in _top(findings, "owasp_top10", 10, 60) if k and str(k).lower() != "unknown"]
    if owasp_pairs:
        story.append(P("3. OWASP Top 10:2025 Mapping", h2))
        buf_img = _vbar_png(owasp_pairs)
        if buf_img:
            story.append(_img_flowable(buf_img, 120, mm))
        ow_data = [[Paragraph("<b>OWASP Top 10:2025</b>", cell_white), Paragraph("<b>Count</b>", cell_white)]]
        for k, v in owasp_pairs:
            ow_data.append([Paragraph(_esc(k), cell), Paragraph(str(v), cell)])
        ot = Table(ow_data, colWidths=[400, 70], repeatRows=1)
        ot.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                                ("GRID", (0, 0), (-1, -1), .5, colors.HexColor("#e5e7eb")),
                                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
                                ("LEFTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
        story.append(ot)

    # Findings by category / top files
    by_cat = {}
    by_file = {}
    for f in s["findings"]:
        cat = (f.get("category") or f.get("type") or "other").lower()
        by_cat[cat] = by_cat.get(cat, 0) + 1
        fp = f.get("file_path") or ""
        if fp:
            by_file[fp] = by_file.get(fp, 0) + 1
    if by_cat:
        story.append(P("4. Findings Breakdown", h2))
        cat_rows = [[Paragraph("<b>Category</b>", cell_white), Paragraph("<b>Count</b>", cell_white)]]
        for k,v in sorted(by_cat.items(), key=lambda x:(-x[1], x[0])):
            cat_rows.append([Paragraph(_esc(_pdf_text(k)), cell), Paragraph(_esc(_pdf_text(str(v))), cell)])
        cat_t = Table(cat_rows, colWidths=[350, 160])
        cat_t.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#374151")),
            ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white, colors.HexColor("#f9fafb")]),
            ("BOX",(0,0),(-1,-1),0.75,colors.HexColor("#d1d5db")),
            ("INNERGRID",(0,0),(-1,-1),0.25,colors.HexColor("#e5e7eb")),
            ("PADDING",(0,0),(-1,-1),5),
        ]))
        story.append(cat_t)
        if by_file:
            story.append(Spacer(1, 6))
            top_files = sorted(by_file.items(), key=lambda x:(-x[1], x[0]))[:10]
            tf_rows = [[Paragraph("<b>Top Affected Files</b>", cell_white), Paragraph("<b>Findings</b>", cell_white)]]
            for k,v in top_files:
                tf_rows.append([Paragraph(_esc(_pdf_text(k)), cell), Paragraph(_esc(_pdf_text(str(v))), cell)])
            tf_t = Table(tf_rows, colWidths=[430, 80])
            tf_t.setStyle(TableStyle([
                ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#111827")),
                ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white, colors.HexColor("#f9fafb")]),
                ("BOX",(0,0),(-1,-1),0.75,colors.HexColor("#d1d5db")),
                ("INNERGRID",(0,0),(-1,-1),0.25,colors.HexColor("#e5e7eb")),
                ("PADDING",(0,0),(-1,-1),5),
            ]))
            story.append(tf_t)
        # renumber next section dynamically was already set; adjust label below
    story.append(P("5. Scanner Coverage", h2))
    cov = [[Paragraph("<b>Tool</b>", cell_white), Paragraph("<b>Status</b>", cell_white),
            Paragraph("<b>Findings</b>", cell_white), Paragraph("<b>Note</b>", cell_white)]]
    for r in s["tools"]:
        cov.append([Paragraph(_esc(str(r.get("tool", ""))), cell),
                    Paragraph(_esc(str(r.get("status", ""))), cell),
                    Paragraph(_esc(str(r.get("findings_count", 0))), cell),
                    Paragraph(_esc(_truncate(str(r.get("error", "") or ""), 110)), cell)])
    if not s["tools"]:
        cov.append([Paragraph("No scanner results", cell), Paragraph("-", cell), Paragraph("0", cell), Paragraph("-", cell)])
    ct = Table(cov, colWidths=[100, 75, 65, 270], repeatRows=1)
    ct.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                            ("GRID", (0, 0), (-1, -1), .5, colors.HexColor("#e5e7eb")),
                            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
                            ("VALIGN", (0, 0), (-1, -1), "TOP"),
                            ("LEFTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
    story.append(ct)
    story.append(P("Methodology: local static/secret/IaC scanning of the submitted project only. No data is sent to the internet by the "
                   "scan itself. Findings should be validated in context before deployment decisions.", body))

    story.append(PageBreak())
    story.append(P("6. Detailed Findings", h2))
    story.append(P(f"Total findings in this report: {s['total']}, sorted by severity. Severity is normalised "
                   f"(Critical > High > Medium > Low > Info/Unknown). Paths are relative to the scanned project; "
                   f"secret-looking values are redacted (full values remain in the JSON/SARIF download).", body))
    if not findings:
        story.append(P("No findings were reported by the enabled scanners.", body))
    else:
        head = [Paragraph(f"<b>{h}</b>", cell_white) for h in ("#", "Severity", "Tool", "Finding", "File / Location", "Standards")]
        rows_data = [head]
        sev_row_colors = {"CRITICAL": "#fdf2f2", "HIGH": "#fff1f2", "MEDIUM": "#fffbeb", "LOW": "#eff6ff", "INFO": "#f9fafb", "UNKNOWN": "#f9fafb"}
        for i, f in enumerate(findings, 1):
            sev_name = str(f.get("severity") or "UNKNOWN").upper()
            sev_style = sev_styles.get(sev_name, cell)
            sev_label = "UNK" if sev_name == "UNKNOWN" else sev_name
            finding_html = _esc(_short_text(f, 260))
            rule_id = _collapse(f.get("rule_id") or "")
            if rule_id and rule_id.lower() not in _short_text(f, 260).lower():
                finding_html += f"<br/><font color=\"#6b7280\" size=\"7\">Rule: {_esc(_truncate(rule_id, 80))}</font>"
            conf = _collapse(f.get("confidence") or "")
            if conf:
                finding_html += f"<br/><font color=\"#6b7280\" size=\"7\">Confidence: {_esc(conf)} | Status: New</font>"
            else:
                finding_html += "<br/><font color=\"#6b7280\" size=\"7\">Status: New</font>"
            rows_data.append([
                Paragraph(str(i), cell),
                Paragraph(f"<b>{_esc(sev_label)}</b>", sev_style),
                Paragraph(_esc(str(f.get("tool") or "")), cell),
                Paragraph(finding_html, cell),
                Paragraph(_esc(_display_path(f)), mono),
                Paragraph(_compact_standards(f), cell),
            ])
        ft = Table(rows_data, colWidths=[22, 50, 48, 185, 95, 110], repeatRows=1)
        style_cmds = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fcfcfd")]),
            ("GRID", (0, 0), (-1, -1), .35, colors.HexColor("#d1d5db")),
            ("LINEBELOW", (0, 0), (-1, 0), 1, colors.HexColor("#111827")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]
        for row_idx, f in enumerate(findings, 1):
            sev_name = str(f.get("severity") or "UNKNOWN").upper()
            bg = sev_row_colors.get(sev_name)
            if bg:
                style_cmds.append(("BACKGROUND", (0, row_idx), (-1, row_idx), colors.HexColor(bg)))
        ft.setStyle(TableStyle(style_cmds))
        story.append(ft)

    # PoC / vulnerable code evidence
    poc_items = [(i + 1, f) for i, f in enumerate(findings) if str(f.get("code_snippet") or "").strip()]
    story.append(Spacer(1, 8))
    story.append(P("7. Vulnerable Code Evidence (PoC)", h2))
    if not poc_items:
        story.append(P("No source code snippets were captured for the reported findings. Re-run a scan on a local source folder to capture line-level evidence.", body))
    else:
        story.append(P("Code snippets captured from the scanned source at the reported location (the vulnerable line is marked with '>'). Review in context before remediation.", body))
        for n, f in poc_items[:80]:
            sev_name = str(f.get("severity") or "UNKNOWN").upper()
            loc = _display_path(f)
            title = _short_text(f, 180)
            raw_path = str(f.get("file_path") or "N/A")
            line_no = f.get("line")
            line_txt = str(line_no) if line_no else "N/A"
            if f.get("end_line") and f.get("end_line") != line_no:
                line_txt += f"-{f.get('end_line')}"
            meta = f"{sev_name} | {f.get('tool','')} | {f.get('cwe') or 'CWE: N/A'} | Status: New"
            story.append(Paragraph(
                f"<b>{n}. {_esc(_pdf_text(title))}</b><br/>"
                f"<font size='8' color='#374151'><b>Path:</b> {_esc(_pdf_text(raw_path))}<br/>"
                f"<b>Line:</b> {_esc(_pdf_text(line_txt))} &nbsp;|&nbsp; <b>Location:</b> {_esc(_pdf_text(loc))}</font><br/>"
                f"<font size='8' color='#6b7280'>{_esc(_pdf_text(meta))}</font>",
                body
            ))
            snippet = _pdf_text(f.get("code_snippet") or "")[:4000]
            story.append(Preformatted(snippet, code))
            story.append(Spacer(1, 4))
        if len(poc_items) > 80:
            story.append(P(f"... {len(poc_items) - 80} additional PoC snippets omitted from PDF (see JSON/HTML report for full details).", small))

    story.append(Spacer(1, 8))
    story.append(P("8. Risk Notes & Limitations", h2))
    story.append(bullet("Static analysis only", "Results are based on source/config scanning. No runtime exploit validation was performed."))
    story.append(bullet("False positives possible", "Validate findings in code context before making production changes."))
    story.append(bullet("Coverage depends on tools", "Only scanners installed/available at scan time contributed results."))
    story.append(bullet("Secret exposure", "If any real secret was detected, rotate/revoke it immediately and audit usage history."))

    story.append(PageBreak())
    story.append(P("9. Remediation Roadmap & Next Steps", h2))
    for title, text in _remediation(findings):
        story.append(bullet(title, text))
    story.append(Spacer(1, 6))
    story.append(P("Disclaimer: This is an automated local scan report generated by SentinelScan from scanner output. "
                   "It does not replace professional penetration testing or manual code review. Validate all findings, "
                   "rotate any real exposed secrets immediately, and re-scan after remediation.", small))

    doc.build(story, onFirstPage=header_footer, onLaterPages=header_footer)
    return buf.getvalue()


# ---------------------------------------------------------------- HTML
def generate_html_report(report: dict) -> str:
    s = _summary(report)
    findings, sev = s["findings"], s["sev"]
    e = _esc

    def vbar_chart(pairs, colors=None):
        pairs = [(str(k), int(v)) for k, v in pairs if int(v) > 0]
        if not pairs:
            return "<p class='muted'>No data.</p>"
        mx = max(v for _, v in pairs) or 1
        cols = []
        for i, (label, val) in enumerate(pairs):
            color = colors[i % len(colors)] if colors else PALETTE[i % len(PALETTE)]
            pct = max(4, int(100 * val / mx)) if mx else 4
            cols.append(
                f"<div class='vbar-col'>"
                f"<div class='vbar-val'>{val}</div>"
                f"<div class='vbar-track'><div class='vbar-fill' style='height:{pct}%;background:{e(color)}'></div></div>"
                f"<div class='vbar-label' title='{e(label)}'>{e(label)}</div>"
                f"</div>"
            )
        return f"<div class='vbar-chart'>{''.join(cols)}</div>"

    tool_pairs = [(str(r.get("tool", "")), int(r.get("findings_count", 0) or 0)) for r in s["tools"] if int(r.get("findings_count", 0) or 0) > 0]
    tool_bars = vbar_chart(tool_pairs) if tool_pairs else "<p class='muted'>No tool findings.</p>"
    mx_sev = max(sev.values(), default=1)
    sev_bars = "".join(
        f'<div class="bar-row"><span>{e(k)}</span><div class="bar"><i style="width:{int(100*sev.get(k,0)/mx_sev) if mx_sev else 0}%;background:{SEV_HEX[k]}"></i></div><b>{sev.get(k,0)}</b></div>'
        for k in SEV_ORDER
    )
    owasp_pairs = [(k, v) for k, v in _top(findings, "owasp_top10", 10, 80) if k != "Unknown"]
    owasp_bars = vbar_chart(owasp_pairs, colors=[PALETTE[(i + 2) % len(PALETTE)] for i in range(len(owasp_pairs))]) if owasp_pairs else "<p class='muted'>No OWASP mapping.</p>"
    recs = "".join(f"<li><b>{e(t)}:</b> {e(x)}</li>" for t, x in _remediation(findings))
    rows = ""
    for i, f in enumerate(findings, 1):
        sev_name = e(str(f.get("severity") or "UNKNOWN"))
        rule = _collapse(f.get("rule_id") or "")
        rule_html = f"<div class='muted'>{e(_truncate(rule, 90))}</div>" if rule and rule.lower() not in _short_text(f).lower() else ""
        conf = e(str(f.get('confidence') or ''))
        conf_html = f"<div class='muted'>Confidence: {conf} | Status: New</div>" if conf else "<div class='muted'>Status: New</div>"
        snippet = str(f.get('code_snippet') or '').strip()
        loc = _display_path(f)
        if snippet:
            # highlight marker line
            esc_lines = []
            for ln in _truncate(snippet, 1600).split('\n'):
                if ln.startswith('> '):
                    esc_lines.append(f"<span style='display:block;background:rgba(239,68,68,.18);color:#fecaca;'>{e(ln)}</span>")
                else:
                    esc_lines.append(f"<span style='display:block;'>{e(ln)}</span>")
            line_no = f.get('line')
            end_line = f.get('end_line')
            line_txt = str(line_no) if line_no else 'N/A'
            if end_line and end_line != line_no:
                line_txt += f" - {end_line}"
            poc_html = (f"<details open><summary style='cursor:pointer;color:#f3f3f3;font-weight:600;'>PoC Evidence (Path + Line + Code)</summary>"
                        f"<div style='margin:8px 0;padding:8px 10px;border:1px solid #2a2a2a;border-radius:8px;background:#141414;font-size:12px;line-height:1.7;'>"
                        f"<div><b>Path:</b> <code>{e(str(f.get('file_path') or 'N/A'))}</code></div>"
                        f"<div><b>Line:</b> <code>{e(line_txt)}</code></div>"
                        f"<div><b>Location:</b> <code>{e(loc)}</code></div>"
                        f"</div>"
                        f"<pre class='poc'>{''.join(esc_lines)}</pre></details>")
        else:
            line_no = f.get('line')
            loc_txt = str(f.get('file_path') or 'N/A') + (f":{line_no}" if line_no else "")
            poc_html = f"<span class='muted'>No snippet. Location: <code>{e(loc_txt)}</code></span>"
        rows += (f"<tr><td>{i}</td><td><span class='tag {sev_name}'>{sev_name}</span></td>"
                 f"<td>{e(str(f.get('tool') or ''))}</td><td><b>{e(_short_text(f))}</b>{rule_html}{conf_html}</td>"
                 f"<td><code>{e(_display_path(f))}</code></td><td>{_compact_standards(f)}</td><td>{poc_html}</td></tr>\n")
    if not rows:
        rows = "<tr><td colspan='7'>No findings.</td></tr>"
    cards = "".join(f'<div class="stat"><label>{k}</label><strong style="color:{SEV_HEX[k]}">{sev.get(k,0)}</strong></div>' for k in SEV_ORDER)
    tools_rows = "".join(
        f"<tr><td>{e(str(r.get('tool','')))}</td><td><span class='status {e(str(r.get('status','')).lower())}'>{e(str(r.get('status','')))}</span></td><td>{r.get('findings_count',0)}</td><td class='muted'>{e(_truncate(str(r.get('error','') or ''), 120))}</td></tr>"
        for r in s["tools"]) or "<tr><td colspan='4' class='muted'>No scanner results.</td></tr>"

    logo = '''<svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <circle cx="12" cy="12" r="8.5" stroke="rgba(255,255,255,0.9)" stroke-width="1.4"/>
      <circle cx="12" cy="12" r="5.5" stroke="rgba(255,255,255,0.65)" stroke-width="1.2"/>
      <circle cx="12" cy="12" r="2.5" stroke="rgba(255,255,255,0.65)" stroke-width="1.1"/>
      <path d="M12 12 L12 3.5 A8.5 8.5 0 0 1 18.8 7.2 Z" fill="rgba(255,255,255,0.12)" stroke="rgba(255,255,255,0.35)" stroke-width="0.8"/>
      <path d="M12 12L18.8 7.2" stroke="#ffffff" stroke-width="1.6" stroke-linecap="round"/>
      <circle cx="12" cy="12" r="1" fill="#ffffff"/>
      <circle cx="16.6" cy="9.1" r="1" fill="#ffffff"/>
    </svg>'''
    favicon = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect rx='14' width='64' height='64' fill='%23111'/%3E%3Ccircle cx='32' cy='32' r='20' stroke='%23fff' stroke-width='2.5' fill='none'/%3E%3Ccircle cx='32' cy='32' r='13' stroke='%23fff' stroke-width='2' fill='none' opacity='.75'/%3E%3Ccircle cx='32' cy='32' r='6' stroke='%23fff' stroke-width='1.8' fill='none' opacity='.75'/%3E%3Cpath d='M32 32 L32 12 A20 20 0 0 1 48 20 Z' fill='%23ffffff' fill-opacity='.18' stroke='%23fff' stroke-opacity='.35' stroke-width='1'/%3E%3Cpath d='M32 32L48 20' stroke='%23fff' stroke-width='2.8' stroke-linecap='round'/%3E%3Ccircle cx='32' cy='32' r='2.2' fill='%23fff'/%3E%3Ccircle cx='42.5' cy='24.5' r='2.2' fill='%23fff'/%3E%3C/svg%3E"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SentinelScan Security Assessment Report - {e(s['target'])}</title>
<link rel="icon" href="{favicon}">
<style>
:root{{--bg:#0b0b0b;--card:#121212;--card2:#161616;--border:#222;--text:#f3f3f3;--muted:#9a9a9a;}}
*{{box-sizing:border-box}}
body{{font-family:Inter,Segoe UI,Arial,sans-serif;background:radial-gradient(circle at 50% 0%,#2a2a2a 0%,#141414 70%);color:var(--text);margin:0;padding:0}}
.wrap{{max-width:none;width:100%;margin:0;padding:16px 16px 40px;box-sizing:border-box}}
.header{{display:flex;align-items:center;gap:14px;margin-bottom:18px}}
.logo{{width:44px;height:44px;border-radius:50%;background:#111;border:1px solid #2a2a2a;display:flex;align-items:center;justify-content:center;flex:0 0 44px}}
.brand h1{{font-size:28px;margin:0;letter-spacing:-.02em}} .brand .sub{{color:var(--muted);font-size:12px;margin-top:4px}}
h2{{margin:0 0 12px;font-size:18px}} .muted{{color:var(--muted);font-size:12px}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:18px;padding:20px;margin-top:16px}}
.meta{{color:var(--muted);font-size:13px;margin:10px 0 0}} .meta b{{color:#ddd}}
.risk{{display:inline-block;padding:8px 14px;border-radius:999px;color:#fff;font-weight:700;background:{'#7f1d1d' if s['risk']=='CRITICAL' else '#dc2626' if s['risk']=='HIGH' else '#16a34a'};margin-top:12px}}
.grid{{display:grid;grid-template-columns:repeat(6,1fr);gap:12px}} @media(max-width:900px){{.grid{{grid-template-columns:repeat(2,1fr)}}}}
.stat{{background:var(--card2);border:1px solid var(--border);border-radius:14px;padding:16px}} .stat label{{display:block;color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em}} .stat strong{{font-size:28px}}
.bar-row{{display:grid;grid-template-columns:280px 1fr 40px;gap:10px;align-items:center;margin:8px 0;font-size:13px;color:#ddd}}
.bar{{background:#1d1d1d;border:1px solid #2a2a2a;border-radius:999px;height:14px;overflow:hidden}} .bar i{{display:block;height:100%}}
.vbar-chart{{display:flex;align-items:flex-end;gap:18px;min-height:260px;padding:16px 8px 0;border-bottom:1px solid #2a2a2a;overflow-x:auto}}
.vbar-col{{flex:1 1 70px;min-width:70px;max-width:140px;display:flex;flex-direction:column;align-items:center}}
.vbar-val{{font-size:13px;font-weight:700;color:#f3f4f6;margin-bottom:6px}}
.vbar-track{{width:100%;height:190px;display:flex;align-items:flex-end;justify-content:center}}
.vbar-fill{{width:72%;min-height:4px;border-radius:8px 8px 0 0;box-shadow:0 4px 14px rgba(0,0,0,.25)}}
.vbar-label{{margin-top:10px;font-size:12px;color:#d1d5db;text-align:center;line-height:1.3;word-break:break-word;min-height:34px}}
.poc{{margin-top:8px;padding:10px;border:1px solid #2a2a2a;border-radius:8px;background:#0f0f0f;color:#d4d4d4;overflow:auto;white-space:pre-wrap;word-break:break-word;font-size:11px;line-height:1.5;max-height:260px}}
table{{width:100%;border-collapse:collapse;font-size:13px;table-layout:fixed}} th,td{{border-bottom:1px solid #1f1f1f;padding:10px;text-align:left;vertical-align:top;word-break:break-word;overflow-wrap:anywhere;white-space:normal}} th{{background:#161616;color:#cfcfcf;font-size:11px;text-transform:uppercase;letter-spacing:.04em}}
.tag{{font-size:10px;font-weight:700;padding:4px 8px;border-radius:999px;background:#1f1f1f;color:#cfcfcf;display:inline-block}} .tag.CRITICAL{{background:rgba(127,29,29,.28);color:#fecaca}} .tag.HIGH{{background:rgba(220,38,38,.16);color:#fca5a5}} .tag.MEDIUM{{background:rgba(250,204,21,.14);color:#facc15}} .tag.LOW{{background:rgba(96,165,250,.14);color:#93c5fd}} .tag.INFO,.tag.UNKNOWN{{background:#1f1f1f;color:#a3a3a3}}
code{{background:#1d1d1d;color:#d4d4d4;padding:2px 6px;border-radius:6px;font-size:12px;word-break:break-all;border:1px solid #2a2a2a}}
.status{{font-size:10px;padding:4px 8px;border-radius:999px;background:#1f1f1f;color:#aaa;font-weight:600;text-transform:lowercase}} .status.success{{background:rgba(52,211,153,.12);color:#34d399}} .status.failed{{background:rgba(239,68,68,.12);color:#fca5a5}} .status.skipped{{background:#1a1a1a;color:#888}}
ul{{margin:8px 0 0 18px;padding:0}} li{{margin:6px 0;color:#d6d6d6}} li b{{color:#f0f0f0}}
@media print{{body{{background:#fff;color:#111;padding:0}} .card,.stat{{background:#fff;border-color:#ddd;box-shadow:none}} .muted,.meta,.bar-row,li{{color:#444}} th{{background:#f7f7f7;color:#333}} td{{border-color:#e5e5e5}} code{{background:#f3f4f6;color:#111;border-color:#ddd}} .logo{{border-color:#ddd}}}}
</style></head><body><div class="wrap">
<div class="header"><div class="logo">{logo}</div><div class="brand"><h1>SentinelScan Security Assessment Report</h1><div class="sub">Local SAST / SCA / Secrets / IaC security scanner</div></div></div>
<p class="meta">Target: <b>{e(s['target'])}</b> &middot; Generated: {e(s['date'])} &middot; Engine: SentinelScan</p>
<div style="display:flex;gap:16px;align-items:stretch;flex-wrap:wrap;margin-top:12px;">
  <div style="background:#161616;border:1px solid #2a2a2a;border-radius:16px;padding:16px 20px;display:flex;align-items:center;gap:16px;min-width:260px;">
    <div style="width:72px;height:72px;border-radius:16px;display:flex;align-items:center;justify-content:center;font-size:42px;font-weight:800;color:#fff;background:{'#166534' if s['score']>=90 else '#1d4ed8' if s['score']>=75 else '#a16207' if s['score']>=60 else '#c2410c' if s['score']>=40 else '#991b1b'};">{e(str(s['grade']))}</div>
    <div>
      <div style="font-size:12px;color:#9a9a9a;text-transform:uppercase;letter-spacing:.05em;">Security Score</div>
      <div style="font-size:30px;font-weight:800;color:#fff;line-height:1.1;">{s['score']}<span style="font-size:14px;color:#9a9a9a;">/100</span></div>
      <div style="margin-top:8px;"><span class="risk" style="margin-top:0;">Overall Risk: {e(s['risk'])}</span></div>
    </div>
  </div>
  <div style="background:#161616;border:1px solid #2a2a2a;border-radius:16px;padding:16px 20px;min-width:260px;flex:1;">
    <div style="font-size:12px;color:#9a9a9a;text-transform:uppercase;letter-spacing:.05em;margin-bottom:8px;">Scan Info</div>
    <div style="font-size:13px;color:#d6d6d6;line-height:1.8;">
      <div><b>Target:</b> {e(s['target'])}</div>
      <div><b>Profile:</b> {e(s.get('profile','full'))}</div>
      <div><b>Scanners:</b> {s.get('scanners_ran',0)}/{s.get('scanners_total',0)} ran</div>
      <div><b>Findings:</b> {s['total']} (unique: {s.get('unique_findings', s['total'])})</div>
    </div>
  </div>
</div>
<div class="card"><h2>Executive Summary</h2>
<p>Total findings: <b>{s['total']}</b> &mdash; {e(s['risk_text'])}</p>
<p class="muted" style="font-size:13px;line-height:1.7;color:#cfcfcf;">SentinelScan assessed the submitted project with the enabled scanners (secrets, SAST, SCA, IaC), sorted by severity. Standards mapping: OWASP Top 10:2025, CWE, MITRE ATT&amp;CK, ASVS 5.0.0 (L1-L3), WSTG v4.2, MASVS. Intel sources supported: CVE List V5, NVD, OSV, CISA KEV, EPSS. Paths are relative; secret-looking values are redacted.</p>
<ul>{recs}</ul></div>
<div class="grid" style="margin-top:16px">{cards}<div class="stat"><label>Total</label><strong style="color:#fff">{s['total']}</strong></div></div>
<div class="card"><h2>Severity Distribution</h2>{sev_bars}</div>
<div class="card"><h2>Findings by Tool</h2>{tool_bars}</div>
<div class="card"><h2>OWASP Top 10:2025 Mapping</h2>{owasp_bars}</div>
<div class="card"><h2>Scanner Coverage</h2><div style="overflow:auto"><table><tr><th>Tool</th><th>Status</th><th>Findings</th><th>Note</th></tr>{tools_rows}</table></div></div>
<div class="card"><h2>Detailed Findings ({s['total']})</h2>
<div style="overflow:auto"><table><tr><th>#</th><th>Severity</th><th>Tool</th><th>Finding</th><th>File</th><th>OWASP/CWE/ASVS/WSTG/MITRE/MASVS</th><th>PoC Code</th></tr>{rows}</table></div></div>
<p class="muted" style="margin-top:18px;">Automated local scan report by SentinelScan. Validate findings in context, rotate any real exposed secrets immediately, and re-scan after remediation. Use your browser's Print to PDF as an alternative to the server-generated PDF.</p>
</div></body></html>"""

