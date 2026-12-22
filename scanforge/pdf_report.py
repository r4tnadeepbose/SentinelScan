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
    return html.escape(str(text if text is not None else ""), quote=False)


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
        out.append(((k[:truncate] + "…") if len(k) > truncate else k, v))
    return out


def _collapse(text: Any) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()


def _truncate(text: str, n: int) -> str:
    text = _collapse(text)
    if len(text) <= n:
        return text
    cut = text[:n - 1]
    return cut.rsplit(" ", 1)[0] + "…"


_SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN[A-Z ]*PRIVATE KEY-----.*?-----END[A-Z ]*PRIVATE KEY-----", re.S), "[PRIVATE KEY REDACTED]"),
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)(\s*[:=]\s*)([\"']?)[^\s\"',;]+(?:[\"'])?"), r"\1\2\3***\3"),
    (re.compile(r"sk_(?:test|live)_[A-Za-z0-9_\-]+"), "sk_***"),
    (re.compile(r"ghp_[A-Za-z0-9]+"), "ghp_***"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AKIA***"),
    (re.compile(r"AIza[0-9A-Za-z_\-]{10,}"), "AIza***"),
    (re.compile(r"https://hooks\.slack\.com/services/[^\s\"']+"), "https://hooks.slack.com/services/***"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9_\-\.=]+"), "Bearer ***"),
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
        text = f"{title} — {msg}"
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
        raw = "…/" + "/".join(parts[-2:]) if len(parts) >= 2 else raw[:24] + "…" + raw[-24:]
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
        m = re.search(r"\b(ATHZ|ATHN|SESS|INPV|CONF|INFO|CRYP|BUSL|ERRH|CLNT|APIT)-\d+(?:\.\d+)?", wstg)
        if m:
            parts.append(("WSTG", "WSTG-" + m.group(0)))
        elif wstg.startswith("WSTG-"):
            parts.append(("WSTG", re.split(r"[\s/]", wstg)[0]))
        else:
            parts.append(("WSTG", _truncate(wstg, 40)))

    mitre_codes: list[str] = []
    for item in f.get("mitre_attack") or []:
        m = re.search(r"\bT\d{4}(?:\.\d{3})?\b", str(item))
        if m and m.group(0) not in mitre_codes:
            mitre_codes.append(m.group(0))
    if mitre_codes:
        parts.append(("MITRE", ", ".join(mitre_codes)))

    masvs = str(f.get("masvs") or "")
    if masvs:
        parts.append(("MASVS", _truncate(masvs.split("/")[0].strip(), 28)))

    if not parts:
        return "—"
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


def _summary(report: dict) -> dict[str, Any]:
    findings = _sorted_findings(report.get("findings") or [])
    _strip_common_prefix(findings, report)
    sev = dict(report.get("severity_summary") or {})
    for s in SEV_ORDER:
        sev.setdefault(s, 0)
    risk, risk_text = overall_risk(sev)
    return {
        "findings": findings, "sev": sev, "risk": risk, "risk_text": risk_text,
        "total": report.get("total_findings", len(findings)),
        "target": (report.get("target_label") or report.get("target") or "Uploaded project"),
        "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "tools": report.get("scanner_results") or [],
    }


# ---------------------------------------------------------------- PDF
def generate_pdf_bytes(report: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (Image, PageBreak, Paragraph,
                                    SimpleDocTemplate, Spacer, Table, TableStyle)

    s = _summary(report)
    findings, sev = s["findings"], s["sev"]
    buf = io.BytesIO()
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1x", parent=styles["Title"], fontSize=26, leading=30, textColor=colors.HexColor("#111827"), alignment=TA_LEFT)
    h2 = ParagraphStyle("h2x", parent=styles["Heading1"], fontSize=16, leading=20, textColor=colors.HexColor("#1d4ed8"), spaceBefore=14, spaceAfter=8)
    h3 = ParagraphStyle("h3x", parent=styles["Heading2"], fontSize=12, leading=15, textColor=colors.HexColor("#111827"), spaceBefore=10, spaceAfter=6)
    body = ParagraphStyle("bodyx", parent=styles["BodyText"], fontSize=10, leading=14, textColor=colors.HexColor("#374151"))
    body_indent = ParagraphStyle("bodyi", parent=body, leftIndent=14, firstLineIndent=0, spaceAfter=4, bulletIndent=0)
    small = ParagraphStyle("smallx", parent=body, fontSize=7.5, leading=9.5)
    cell = ParagraphStyle("cellx", parent=small, fontSize=8, leading=10)
    cell_white = ParagraphStyle("cellw", parent=cell, textColor=colors.white, fontName="Helvetica-Bold")
    cell_white_big = ParagraphStyle("cellwb", parent=cell_white, fontSize=12, leading=14)
    mono = ParagraphStyle("monox", parent=small, fontName="Courier", fontSize=6.5, leading=8)
    sev_styles = {
        sev_name: ParagraphStyle(f"sev_{sev_name}", parent=cell, textColor=colors.HexColor(hexcol), fontName="Helvetica-Bold")
        for sev_name, hexcol in SEV_HEX.items()
    }

    def P(txt, style=body):
        return Paragraph(_esc(txt), style)

    def bullet(title, text):
        return Paragraph(f"- <b>{_esc(title)}:</b> {_esc(text)}", body_indent)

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
    story.append(P("Security Assessment Report", h1))
    story.append(Spacer(1, 2))

    risk_col = {"CRITICAL": "#7f1d1d", "HIGH": "#dc2626", "MEDIUM": "#d97706", "LOW": "#16a34a"}[s["risk"]]
    info_data = [
        [Paragraph("<b>Target</b>", cell), Paragraph(_esc(s["target"]), cell)],
        [Paragraph("<b>Generated</b>", cell), Paragraph(_esc(s["date"]), cell)],
        [Paragraph("<b>Scanners</b>", cell), Paragraph(_esc("Gitleaks, TruffleHog, Semgrep, OpenGrep, Checkov, Terrascan"), cell)],
        [Paragraph("<b>Overall Risk</b>", cell_white), Paragraph(f"<b>{_esc(s['risk'])}</b>", cell_white_big)],
        [Paragraph("<b>Summary</b>", cell), Paragraph(_esc(s["risk_text"]), cell)],
    ]
    info = Table(info_data, colWidths=[95, 415])
    info.setStyle(TableStyle([
        ("BACKGROUND", (0, 3), (-1, 3), colors.HexColor(risk_col)),
        ("TEXTCOLOR", (0, 3), (-1, 3), colors.white),
        ("BACKGROUND", (0, 4), (-1, 4), colors.HexColor("#fef2f2" if s["risk"] in ("CRITICAL", "HIGH") else "#f0fdf4")),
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
    story.append(P("Standards mapping applied to every finding where applicable: OWASP Top 10 (2021), CWE, MITRE ATT&CK, "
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
        story.append(_img_flowable(pie, 165, mm))
    tool_pairs = [(str(r.get("tool", "")), int(r.get("findings_count", 0) or 0)) for r in s["tools"]]
    tool_pairs = [(a, b) for a, b in tool_pairs if b > 0]
    if tool_pairs:
        story.append(P("Findings by Tool", h3))
        buf_img = _hbar_png(tool_pairs)
        if buf_img:
            story.append(_img_flowable(buf_img, 165, mm))
    cat_pairs = [(k,v) for k,v in _top(findings, "category", 8) if str(k).lower() != "unknown"]
    if cat_pairs:
        story.append(P("Findings by Category", h3))
        buf_img = _hbar_png(cat_pairs)
        if buf_img:
            story.append(_img_flowable(buf_img, 165, mm))

    owasp_pairs = [(k, v) for k, v in _top(findings, "owasp_top10", 10, 60) if k and str(k).lower() != "unknown"]
    if owasp_pairs:
        story.append(P("3. OWASP Top 10 Mapping", h2))
        buf_img = _hbar_png(owasp_pairs)
        if buf_img:
            story.append(_img_flowable(buf_img, 165, mm))
        ow_data = [[Paragraph("<b>OWASP Top 10</b>", cell_white), Paragraph("<b>Count</b>", cell_white)]]
        for k, v in owasp_pairs:
            ow_data.append([Paragraph(_esc(k), cell), Paragraph(str(v), cell)])
        ot = Table(ow_data, colWidths=[400, 70], repeatRows=1)
        ot.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                                ("GRID", (0, 0), (-1, -1), .5, colors.HexColor("#e5e7eb")),
                                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
                                ("LEFTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
        story.append(ot)

    story.append(P("4. Scanner Coverage", h2))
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

    # Top affected files (quick hotspot view)
    file_counts = Counter(_display_path(f).split(":")[0] for f in findings)
    file_top = [(k, v) for k, v in file_counts.most_common(10) if k and k != "unknown"]
    if file_top:
        story.append(P("Top Affected Files", h3))
        ff = [[Paragraph("<b>File</b>", cell_white), Paragraph("<b>Findings</b>", cell_white)]]
        for k, v in file_top:
            ff.append([Paragraph(_esc(k), mono), Paragraph(str(v), cell)])
        ftt = Table(ff, colWidths=[410, 70], repeatRows=1)
        ftt.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                                 ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
                                 ("GRID", (0, 0), (-1, -1), .5, colors.HexColor("#e5e7eb")),
                                 ("LEFTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
        story.append(ftt)

    story.append(PageBreak())
    story.append(P("5. Detailed Findings", h2))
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
            rows_data.append([
                Paragraph(str(i), cell),
                Paragraph(f"<b>{_esc(sev_label)}</b>", sev_style),
                Paragraph(_esc(str(f.get("tool") or "")), cell),
                Paragraph(finding_html, cell),
                Paragraph(_esc(_display_path(f)), mono),
                Paragraph(_compact_standards(f), cell),
            ])
        ft = Table(rows_data, colWidths=[20, 52, 52, 188, 88, 110], repeatRows=1)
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

    story.append(PageBreak())
    story.append(P("Appendix: Remediation Roadmap", h2))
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

    def bar(label, val, mx, color):
        pct = int(100 * val / mx) if mx else 0
        return (f'<div class="bar-row"><span>{e(label)}</span>'
                f'<div class="bar"><i style="width:{pct}%;background:{color}"></i></div><b>{val}</b></div>')

    tool_pairs = [(str(r.get("tool", "")), int(r.get("findings_count", 0) or 0)) for r in s["tools"] if int(r.get("findings_count", 0) or 0) > 0]
    mx_tool = max([v for _, v in tool_pairs], default=1)
    tool_bars = "".join(bar(k, v, mx_tool, PALETTE[i % len(PALETTE)]) for i, (k, v) in enumerate(tool_pairs)) or "<p>No tool findings.</p>"
    mx_sev = max(sev.values(), default=1)
    sev_bars = "".join(bar(k, sev.get(k, 0), mx_sev, SEV_HEX[k]) for k in SEV_ORDER)
    owasp_pairs = [(k, v) for k, v in _top(findings, "owasp_top10", 10, 80) if k != "Unknown"]
    mx_ow = max([v for _, v in owasp_pairs], default=1)
    owasp_bars = "".join(bar(k, v, mx_ow, PALETTE[(i + 2) % len(PALETTE)]) for i, (k, v) in enumerate(owasp_pairs)) or "<p>No OWASP mapping.</p>"
    recs = "".join(f"<li><b>{e(t)}:</b> {e(x)}</li>" for t, x in _remediation(findings))
    rows = ""
    for i, f in enumerate(findings, 1):
        sev_name = e(str(f.get("severity") or "UNKNOWN"))
        rule = _collapse(f.get("rule_id") or "")
        rule_html = f"<div class='muted'>{e(_truncate(rule, 90))}</div>" if rule and rule.lower() not in _short_text(f).lower() else ""
        rows += (f"<tr><td>{i}</td><td><span class='tag {sev_name}'>{sev_name}</span></td>"
                 f"<td>{e(str(f.get('tool') or ''))}</td><td><b>{e(_short_text(f))}</b>{rule_html}</td>"
                 f"<td><code>{e(_display_path(f))}</code></td><td>{_compact_standards(f)}</td></tr>\n")
    if not rows:
        rows = "<tr><td colspan='6'>No findings.</td></tr>"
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
body{{font-family:Inter,Segoe UI,Arial,sans-serif;background:radial-gradient(circle at 50% 0%,#2a2a2a 0%,#141414 70%);color:var(--text);margin:0;padding:20px}}
.wrap{{max-width:1280px;margin:0 auto;padding:24px 8px 60px}}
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
table{{width:100%;border-collapse:collapse;font-size:13px}} th,td{{border-bottom:1px solid #1f1f1f;padding:10px;text-align:left;vertical-align:top}} th{{background:#161616;color:#cfcfcf;font-size:11px;text-transform:uppercase;letter-spacing:.04em}}
.tag{{font-size:10px;font-weight:700;padding:4px 8px;border-radius:999px;background:#1f1f1f;color:#cfcfcf;display:inline-block}} .tag.CRITICAL{{background:rgba(127,29,29,.28);color:#fecaca}} .tag.HIGH{{background:rgba(220,38,38,.16);color:#fca5a5}} .tag.MEDIUM{{background:rgba(250,204,21,.14);color:#facc15}} .tag.LOW{{background:rgba(96,165,250,.14);color:#93c5fd}} .tag.INFO,.tag.UNKNOWN{{background:#1f1f1f;color:#a3a3a3}}
code{{background:#1d1d1d;color:#d4d4d4;padding:2px 6px;border-radius:6px;font-size:12px;word-break:break-all;border:1px solid #2a2a2a}}
.status{{font-size:10px;padding:4px 8px;border-radius:999px;background:#1f1f1f;color:#aaa;font-weight:600;text-transform:lowercase}} .status.success{{background:rgba(52,211,153,.12);color:#34d399}} .status.failed{{background:rgba(239,68,68,.12);color:#fca5a5}} .status.skipped{{background:#1a1a1a;color:#888}}
ul{{margin:8px 0 0 18px;padding:0}} li{{margin:6px 0;color:#d6d6d6}} li b{{color:#f0f0f0}}
@media print{{body{{background:#fff;color:#111;padding:0}} .card,.stat{{background:#fff;border-color:#ddd;box-shadow:none}} .muted,.meta,.bar-row,li{{color:#444}} th{{background:#f7f7f7;color:#333}} td{{border-color:#e5e5e5}} code{{background:#f3f4f6;color:#111;border-color:#ddd}} .logo{{border-color:#ddd}}}}
</style></head><body><div class="wrap">
<div class="header"><div class="logo">{logo}</div><div class="brand"><h1>SentinelScan Security Assessment Report</h1><div class="sub">Local SAST / SCA / Secrets / IaC security scanner</div></div></div>
<p class="meta">Target: <b>{e(s['target'])}</b> &middot; Generated: {e(s['date'])} &middot; Engine: SentinelScan</p>
<p><span class="risk">Overall Risk: {e(s['risk'])}</span></p>
<div class="card"><h2>Executive Summary</h2>
<p>Total findings: <b>{s['total']}</b> &mdash; {e(s['risk_text'])}</p>
<p class="muted" style="font-size:13px;line-height:1.7;color:#cfcfcf;">SentinelScan assessed the submitted project with the enabled scanners (secrets, SAST, SCA, IaC), sorted by severity. Standards mapping: OWASP Top 10, CWE, MITRE ATT&amp;CK, ASVS 5.0.0 (L1-L3), WSTG v4.2, MASVS. Intel sources supported: CVE List V5, NVD, OSV, CISA KEV, EPSS. Paths are relative; secret-looking values are redacted.</p>
<ul>{recs}</ul></div>
<div class="grid" style="margin-top:16px">{cards}<div class="stat"><label>Total</label><strong style="color:#fff">{s['total']}</strong></div></div>
<div class="card"><h2>Severity Distribution</h2>{sev_bars}</div>
<div class="card"><h2>Findings by Tool</h2>{tool_bars}</div>
<div class="card"><h2>OWASP Top 10 Mapping</h2>{owasp_bars}</div>
<div class="card"><h2>Scanner Coverage</h2><div style="overflow:auto"><table><tr><th>Tool</th><th>Status</th><th>Findings</th><th>Note</th></tr>{tools_rows}</table></div></div>
<div class="card"><h2>Detailed Findings ({s['total']})</h2>
<div style="overflow:auto"><table><tr><th>#</th><th>Severity</th><th>Tool</th><th>Finding</th><th>File</th><th>OWASP/CWE/ASVS/WSTG/MITRE/MASVS</th></tr>{rows}</table></div></div>
<p class="muted" style="margin-top:18px;">Automated local scan report by SentinelScan. Validate findings in context, rotate any real exposed secrets immediately, and re-scan after remediation. Use your browser's Print to PDF as an alternative to the server-generated PDF.</p>
</div></body></html>"""
