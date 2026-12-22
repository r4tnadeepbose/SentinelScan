
from __future__ import annotations

import json as _json
import os
import shutil
import tempfile
import time as _time
import uuid as _uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from io import BytesIO
from pathlib import Path
import zipfile
import threading

from flask import Flask, request, render_template_string, jsonify, send_file, abort

from scanforge.scanners import ALL_SCANNERS
from scanforge.scanners.base import ScanResult
from scanforge.cli import to_json
from scanforge.pdf_report import generate_html_report, generate_pdf_bytes

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024 * 1024  # 1GB (local tool)

HISTORY_DIR = Path(__file__).resolve().parent / "history"
HISTORY_DIR.mkdir(exist_ok=True)
HISTORY_INDEX = HISTORY_DIR / "index.json"


def _load_history():
    if HISTORY_INDEX.exists():
        try:
            return _json.loads(HISTORY_INDEX.read_text(encoding='utf-8'))
        except Exception:
            return []
    return []


def _save_history(items):
    HISTORY_INDEX.write_text(_json.dumps(items[:100], ensure_ascii=False, indent=2), encoding='utf-8')


def _save_scan_history(report: dict):
    hid = _time.strftime('%Y%m%d-%H%M%S') + '-' + _uuid.uuid4().hex[:6]
    json_path = HISTORY_DIR / f"{hid}.json"
    html_path = HISTORY_DIR / f"{hid}.html"
    json_path.write_text(_json.dumps(report, ensure_ascii=False), encoding='utf-8')
    try:
        html_text = generate_html_report(report)
    except Exception:
        html_text = "<html><body><h1>Report generation failed</h1></body></html>"
    html_path.write_text(html_text, encoding='utf-8')
    item = {
        'id': hid,
        'created_at': _time.strftime('%Y-%m-%d %H:%M:%S'),
        'target': report.get('target_label') or report.get('target') or 'scan',
        'total_findings': report.get('total_findings', 0),
        'severity_summary': report.get('severity_summary', {}),
        'tools_ran': sum(1 for s in (report.get('scanner_results') or []) if s.get('status') == 'success'),
        'tools_total': len(report.get('scanner_results') or []),
        'json_file': json_path.name,
        'html_file': html_path.name,
    }
    items = _load_history()
    items.insert(0, item)
    _save_history(items)
    return item


def _safe_relpath(name: str) -> Path:
    name = (name or '').replace('\\', '/').lstrip('/')
    parts = [p for p in name.split('/') if p not in ('', '.', '..')]
    return Path(*parts) if parts else Path('file')


def _save_uploads(files, paths) -> Path:
    tmp = Path(tempfile.mkdtemp(prefix='scanforge_'))
    root = tmp / 'project'
    root.mkdir(parents=True, exist_ok=True)
    for f, rel in zip(files, paths):
        rel_path = _safe_relpath(rel or f.filename or 'file')
        dest = root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        f.save(dest)
    return root


def _extract_zip(zip_file) -> Path:
    tmp = Path(tempfile.mkdtemp(prefix='scanforge_'))
    root = tmp / 'project'
    root.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_file) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            rel = _safe_relpath(info.filename)
            dest = root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, open(dest, 'wb') as out:
                shutil.copyfileobj(src, out)
    return root


def _attach_code_snippets(report: dict, target: Path, context: int = 2, max_lines: int = 14) -> dict:
    """Attach a small source snippet for findings that reference a file/line (PoC context)."""
    t = str(target).replace('\\', '/').rstrip('/')
    cache: dict[str, list[str]] = {}
    for f in (report.get('findings') or []):
        if str(f.get('code_snippet') or '').strip():
            continue
        raw = str(f.get('file_path') or '').strip()
        if not raw:
            continue
        p = raw.replace('\\', '/')
        # resolve absolute or relative path
        cand = Path(raw)
        if not cand.is_absolute():
            # try relative to target
            rel = p
            if t and rel.lower().startswith(t.lower() + '/'):
                rel = rel[len(t)+1:]
            cand = target / rel
        try:
            real = cand.resolve()
            # prevent escaping target
            treal = target.resolve()
            if treal not in real.parents and real != treal:
                # allow if same drive path but different? be safe: skip outside target
                pass
        except Exception:
            continue
        if not cand.exists() or not cand.is_file():
            continue
        key = str(cand)
        if key not in cache:
            try:
                # skip very large/binary-ish files
                if cand.stat().st_size > 500_000:
                    cache[key] = []
                else:
                    data = cand.read_bytes()
                    if b'\x00' in data[:4096]:
                        cache[key] = []
                    else:
                        txt = data.decode('utf-8', errors='replace')
                        cache[key] = txt.splitlines()
            except Exception:
                cache[key] = []
        lines = cache.get(key) or []
        if not lines:
            continue
        line = f.get('line')
        try:
            line_n = int(line) if line is not None else None
        except Exception:
            line_n = None
        if line_n is None or line_n <= 0:
            # fallback: show first few lines only for small files? no, avoid noise
            continue
        start = max(1, line_n - context)
        end = min(len(lines), line_n + context)
        # cap total lines
        if (end - start + 1) > max_lines:
            end = min(len(lines), start + max_lines - 1)
        snippet_lines = []
        for i in range(start, end + 1):
            prefix = '>' if i == line_n else ' '
            snippet_lines.append(f"{prefix} {i:4d} | {lines[i-1]}")
        f['code_snippet'] = "\n".join(snippet_lines)
        f['snippet_start_line'] = start
        f['snippet_end_line'] = end
    return report


def _clean_paths(report: dict, target: Path) -> dict:
    t = str(target).replace('\\', '/').rstrip('/')
    for f in (report.get('findings') or []):
        p = str(f.get('file_path') or '').replace('\\', '/')
        if t and p.lower().startswith(t.lower() + '/'):
            p = p[len(t)+1:]
        while p.startswith('/'):
            p = p[1:]
        p = p.replace('\\', '/')
        f['file_path'] = p
    return report


JOBS = {}
JOBS_LOCK = threading.Lock()

def _new_job(label: str, scanners):
    jid = _time.strftime('%Y%m%d%H%M%S') + '-' + _uuid.uuid4().hex[:8]
    job = {
        'id': jid,
        'label': label,
        'status': 'running',
        'created_at': _time.time(),
        'total': len(scanners),
        'completed': 0,
        'events': [{'tool': s.name, 'category': s.category, 'status': 'queued', 'findings_count': 0, 'error': '', 'duration_ms': 0} for s in scanners],
        'report': None,
        'error': None,
    }
    with JOBS_LOCK:
        JOBS[jid] = job
        # keep only recent jobs
        if len(JOBS) > 20:
            for k in list(JOBS.keys())[:-20]:
                del JOBS[k]
    return job

def _job_public(job):
    with JOBS_LOCK:
        return {
            'id': job['id'], 'label': job['label'], 'status': job['status'],
            'total': job['total'], 'completed': job['completed'],
            'events': list(job['events']),
            'error': job.get('error'),
            'target_label': job.get('target_label',''),
        }

def _update_job_event(job, tool, **fields):
    with JOBS_LOCK:
        for ev in job['events']:
            if ev['tool'] == tool:
                ev.update(fields)
                break
        job['completed'] = sum(1 for ev in job['events'] if ev['status'] in ('success','failed','skipped'))


def _run_scan_on_dir(target: Path, label: str, job=None, selected_names=None):
    scanners = list(ALL_SCANNERS)
    if selected_names:
        wanted = {n.strip().lower() for n in selected_names if n and n.strip()}
        scanners = [s for s in scanners if s.name.lower() in wanted]
    results: list[ScanResult] = []
    cpu = os.cpu_count() or 4
    max_workers = min(len(scanners), max(6, cpu)) or 1
    if job:
        with JOBS_LOCK:
            job['total'] = len(scanners)
            job['events'] = [{'tool': s.name, 'category': s.category, 'status': 'queued', 'findings_count': 0, 'error': '', 'duration_ms': 0, 'started_at': None, 'finished_at': None} for s in scanners]
            job['completed'] = 0
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        future_map = {}
        for s in scanners:
            def make_runner(scanner=s):
                def _r():
                    started = _time.time()
                    if job:
                        _update_job_event(job, scanner.name, status='running', started_at=started)
                    res = scanner.run(target, 600 if scanner.name in ('trivy', 'grype', 'osv-scanner') else 300)
                    finished = _time.time()
                    res._duration_ms = int((finished - started) * 1000)  # type: ignore[attr-defined]
                    res._started_at = started  # type: ignore[attr-defined]
                    res._finished_at = finished  # type: ignore[attr-defined]
                    return res
                return _r
            future_map[ex.submit(make_runner())] = s
        for fut in as_completed(future_map):
            s = future_map[fut]
            try:
                res = fut.result()
            except Exception as e:
                res = ScanResult(tool=s.name, status='failed', error=str(e))
            duration_ms = int(getattr(res, '_duration_ms', 0) or 0)
            finished = float(getattr(res, '_finished_at', _time.time()) or _time.time())
            results.append(res)
            if job:
                _update_job_event(job, s.name, status=res.status, findings_count=len(res.findings or []), error=(res.error or '')[:300], duration_ms=duration_ms, finished_at=finished)
    order = {s.name: i for i, s in enumerate(ALL_SCANNERS)}
    results.sort(key=lambda r: order.get(r.tool, 999))
    report = to_json(results, str(target))
    report['target_label'] = label
    report = _attach_code_snippets(report, target)
    report = _clean_paths(report, target)
    return report


@app.get('/')
def index():
    tools = [{"name": s.name, "category": s.category, "installed": s.is_installed()} for s in ALL_SCANNERS]
    return render_template_string(INDEX_HTML, tools=tools)


def _prepare_scan_target():
    # Returns (tmp_dir, target_dir, label) or raises ValueError.
    tmp = None
    target = None
    label = ''
    if 'zip_file' in request.files and request.files['zip_file'].filename:
        z = request.files['zip_file']
        tmp = Path(tempfile.mkdtemp(prefix='scanforge_'))
        target = tmp / 'project'
        target.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(z) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                rel = _safe_relpath(info.filename)
                dest = target / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, open(dest, 'wb') as out:
                    shutil.copyfileobj(src, out)
        label = z.filename.rsplit('.', 1)[0]
    else:
        files = request.files.getlist('files')
        paths = request.form.getlist('paths')
        if not files:
            raise ValueError('No files uploaded. Drop a folder or choose a ZIP.')
        tmp = Path(tempfile.mkdtemp(prefix='scanforge_'))
        target = tmp / 'project'
        target.mkdir(parents=True, exist_ok=True)
        for f, rel in zip(files, paths or [f.filename for f in files]):
            rel_path = _safe_relpath(rel or f.filename or 'file')
            dest = target / rel_path
            dest.parent.mkdir(parents=True, exist_ok=True)
            f.save(dest)
        if paths:
            label = (paths[0].replace('\\','/').split('/')[0] or 'project')
        else:
            label = 'project'
        children = [c for c in target.iterdir() if c.name != '__MACOSX']
        if len(children) == 1 and children[0].is_dir():
            target = children[0]
            if not label:
                label = children[0].name
    return tmp, target, (label or 'uploaded-project')


@app.post('/scan/start')
def scan_start():
    tmp = None
    try:
        tmp, target, label = _prepare_scan_target()
        profile = (request.form.get('profile') or 'full').strip().lower()
        tool_names = request.form.getlist('tools') or []
        scanners = list(ALL_SCANNERS)
        if tool_names:
            wanted = {t.strip().lower() for t in tool_names if t.strip()}
            scanners = [s for s in scanners if s.name.lower() in wanted]
        elif profile == 'secrets':
            scanners = [s for s in scanners if s.category == 'secrets']
        elif profile == 'sast':
            scanners = [s for s in scanners if s.category == 'sast']
        elif profile == 'sca':
            scanners = [s for s in scanners if s.category == 'sca']
        elif profile == 'iac':
            scanners = [s for s in scanners if s.category in ('iac', 'config')]
        # full = all
        if not scanners:
            scanners = list(ALL_SCANNERS)
        job = _new_job(label, scanners)
        job['target_label'] = label
        job['profile'] = profile

        def worker():
            try:
                report = _run_scan_on_dir(target, label, job=job, selected_names=[s.name for s in scanners])
                report['profile'] = profile
                try:
                    hist = _save_scan_history(report)
                    report['history_id'] = hist['id']
                    report['history_html_url'] = f"/history/{hist['id']}/html"
                except Exception:
                    pass
                with JOBS_LOCK:
                    job['report'] = report
                    job['status'] = 'done'
            except Exception as e:
                with JOBS_LOCK:
                    job['status'] = 'error'
                    job['error'] = str(e)
            finally:
                if tmp:
                    shutil.rmtree(tmp, ignore_errors=True)

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        return jsonify({'job_id': job['id'], 'label': label, 'total': len(scanners), 'profile': profile})
    except zipfile.BadZipFile:
        if tmp: shutil.rmtree(tmp, ignore_errors=True)
        return jsonify({'error': 'Invalid ZIP file.'}), 400
    except ValueError as e:
        if tmp: shutil.rmtree(tmp, ignore_errors=True)
        return jsonify({'error': str(e)}), 400
    except Exception as e:
        if tmp: shutil.rmtree(tmp, ignore_errors=True)
        return jsonify({'error': str(e)}), 500


@app.get('/scan/status/<job_id>')
def scan_status(job_id):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
    if not job:
        return jsonify({'error': 'Scan job not found'}), 404
    return jsonify(_job_public(job))


@app.get('/scan/result/<job_id>')
def scan_result(job_id):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job:
            return jsonify({'error': 'Scan job not found'}), 404
        if job['status'] == 'error':
            return jsonify({'error': job.get('error') or 'Scan failed'}), 500
        if job['status'] != 'done':
            return jsonify({'error': 'Scan still running'}), 202
        report = job.get('report')
    if not report:
        return jsonify({'error': 'No report available'}), 500
    return jsonify(report)


@app.post('/scan')
def scan():
    tmp = None
    try:
        target = None
        label = ''
        if 'zip_file' in request.files and request.files['zip_file'].filename:
            z = request.files['zip_file']
            tmp = Path(tempfile.mkdtemp(prefix='scanforge_'))
            target = tmp / 'project'
            target.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(z) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    rel = _safe_relpath(info.filename)
                    dest = target / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info) as src, open(dest, 'wb') as out:
                        shutil.copyfileobj(src, out)
            label = z.filename.rsplit('.', 1)[0]
        else:
            files = request.files.getlist('files')
            paths = request.form.getlist('paths')
            if not files:
                return jsonify({'error': 'No files uploaded. Drop a folder or choose a ZIP.'}), 400
            tmp = Path(tempfile.mkdtemp(prefix='scanforge_'))
            target = tmp / 'project'
            target.mkdir(parents=True, exist_ok=True)
            for f, rel in zip(files, paths or [f.filename for f in files]):
                rel_path = _safe_relpath(rel or f.filename or 'file')
                dest = target / rel_path
                dest.parent.mkdir(parents=True, exist_ok=True)
                f.save(dest)
            # label from top folder
            if paths:
                label = (paths[0].replace('\\','/').split('/')[0] or 'project')
            else:
                label = 'project'
            # flatten single wrapper dir
            children = [c for c in target.iterdir() if c.name != '__MACOSX']
            if len(children) == 1 and children[0].is_dir():
                target = children[0]
                if not label:
                    label = children[0].name

        report = _run_scan_on_dir(target, label or 'uploaded-project')
        try:
            hist = _save_scan_history(report)
            report['history_id'] = hist['id']
            report['history_html_url'] = f"/history/{hist['id']}/html"
        except Exception:
            pass
        return jsonify(report)
    except zipfile.BadZipFile:
        return jsonify({'error': 'Invalid ZIP file.'}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def _report_stem() -> str:
    return "SentinelScan-Report-" + datetime.now().strftime("%Y%m%d-%H%M%S")


@app.post('/report/pdf')
def report_pdf():
    report = request.get_json(silent=True)
    if not isinstance(report, dict) or "findings" not in report:
        return jsonify({"error": "Send a scan report JSON (run a scan first)."}), 400
    try:
        data = generate_pdf_bytes(report)
    except Exception as e:
        return jsonify({"error": f"PDF generation failed: {e}"}), 500
    return send_file(BytesIO(data), mimetype="application/pdf", as_attachment=True,
                     download_name=_report_stem() + ".pdf")


@app.post('/report/html')
def report_html():
    report = request.get_json(silent=True)
    if not isinstance(report, dict) or "findings" not in report:
        return jsonify({"error": "Send a scan report JSON (run a scan first)."}), 400
    try:
        data = generate_html_report(report).encode("utf-8")
    except Exception as e:
        return jsonify({"error": f"HTML report generation failed: {e}"}), 500
    return send_file(BytesIO(data), mimetype="text/html", as_attachment=True,
                     download_name=_report_stem() + ".html")


@app.get('/history')
def history_list():
    return jsonify({'items': _load_history()})


@app.get('/history/<hid>')
def history_get(hid):
    items = _load_history()
    item = next((x for x in items if x.get('id') == hid), None)
    if not item:
        abort(404)
    json_path = HISTORY_DIR / item['json_file']
    if not json_path.exists():
        abort(404)
    return jsonify(_json.loads(json_path.read_text(encoding='utf-8')))


@app.get('/history/<hid>/html')
def history_html(hid):
    items = _load_history()
    item = next((x for x in items if x.get('id') == hid), None)
    if not item:
        abort(404)
    html_path = HISTORY_DIR / item['html_file']
    if not html_path.exists():
        abort(404)
    return send_file(html_path, mimetype='text/html')


@app.get('/history/<hid>/download/html')
def history_download_html(hid):
    items = _load_history()
    item = next((x for x in items if x.get('id') == hid), None)
    if not item:
        abort(404)
    html_path = HISTORY_DIR / item['html_file']
    if not html_path.exists():
        abort(404)
    return send_file(html_path, mimetype='text/html', as_attachment=True, download_name=f"SentinelScan-Report-{hid}.html")



@app.get('/favicon.ico')
def favicon():
    svg = '''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect rx="14" width="64" height="64" fill="#111"/>
  <circle cx="32" cy="32" r="20" stroke="#fff" stroke-width="2.5" fill="none"/>
  <circle cx="32" cy="32" r="13" stroke="#fff" stroke-width="2" fill="none" opacity=".75"/>
  <circle cx="32" cy="32" r="6" stroke="#fff" stroke-width="1.8" fill="none" opacity=".75"/>
  <path d="M32 32 L32 12 A20 20 0 0 1 48 20 Z" fill="#ffffff" fill-opacity=".18" stroke="#fff" stroke-opacity=".35" stroke-width="1"/>
  <path d="M32 32L48 20" stroke="#fff" stroke-width="2.8" stroke-linecap="round"/>
  <circle cx="32" cy="32" r="2.2" fill="#fff"/>
  <circle cx="42.5" cy="24.5" r="2.2" fill="#fff"/>
</svg>'''
    return app.response_class(svg, mimetype='image/svg+xml')

@app.get('/history/<hid>/download/json')
def history_download_json(hid):
    items = _load_history()
    item = next((x for x in items if x.get('id') == hid), None)
    if not item:
        abort(404)
    json_path = HISTORY_DIR / item['json_file']
    if not json_path.exists():
        abort(404)
    return send_file(json_path, mimetype='application/json', as_attachment=True, download_name=f"SentinelScan-Report-{hid}.json")


@app.get('/history/<hid>/download/pdf')
def history_download_pdf(hid):
    items = _load_history()
    item = next((x for x in items if x.get('id') == hid), None)
    if not item:
        abort(404)
    json_path = HISTORY_DIR / item.get('json_file', '')
    if not json_path.exists():
        abort(404)
    report = _json.loads(json_path.read_text(encoding='utf-8'))
    pdf = generate_pdf_bytes(report)
    return send_file(BytesIO(pdf), mimetype='application/pdf', as_attachment=False, download_name=f"SentinelScan-Report-{hid}.pdf")

@app.post('/history/<hid>/delete')
def history_delete(hid):
    items = _load_history()
    item = next((x for x in items if x.get('id') == hid), None)
    if not item:
        return jsonify({'error': 'Not found'}), 404
    for k in ('json_file', 'html_file'):
        fp = HISTORY_DIR / item.get(k, '')
        try:
            if fp.exists():
                fp.unlink()
        except Exception:
            pass
    items = [x for x in items if x.get('id') != hid]
    _save_history(items)
    return jsonify({'ok': True})


@app.post('/history/clear')
def history_clear():
    items = _load_history()
    for item in items:
        for k in ('json_file', 'html_file'):
            fp = HISTORY_DIR / item.get(k, '')
            try:
                if fp.exists():
                    fp.unlink()
            except Exception:
                pass
    _save_history([])
    return jsonify({'ok': True})



INDEX_HTML = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>SentinelScan</title>
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect rx='14' width='64' height='64' fill='%23111'/%3E%3Ccircle cx='32' cy='32' r='20' stroke='%23fff' stroke-width='2.5' fill='none'/%3E%3Ccircle cx='32' cy='32' r='13' stroke='%23fff' stroke-width='2' fill='none' opacity='.75'/%3E%3Ccircle cx='32' cy='32' r='6' stroke='%23fff' stroke-width='1.8' fill='none' opacity='.75'/%3E%3Cpath d='M32 32 L32 12 A20 20 0 0 1 48 20 Z' fill='%23ffffff' fill-opacity='.18' stroke='%23fff' stroke-opacity='.35' stroke-width='1'/%3E%3Cpath d='M32 32L48 20' stroke='%23fff' stroke-width='2.8' stroke-linecap='round'/%3E%3Ccircle cx='32' cy='32' r='2.2' fill='%23fff'/%3E%3Ccircle cx='42.5' cy='24.5' r='2.2' fill='%23fff'/%3E%3C/svg%3E">
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
  <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
  <style>
    :root{--bg-outer:#1c1c1c;--bg-app:#0b0b0b;--bg-card:#121212;--bg-card-inner:#181818;--border:#222;--border-light:#2c2c2c;--text-main:#fff;--text-muted:#888;--text-dim:#555;--blue:#5b8def;--green:#34d399;--green-bg:rgba(52,211,153,.15);--orange:#f97316;--yellow:#facc15;--purple:#a855f7;--red:#ef4444;}
    *{box-sizing:border-box;margin:0;padding:0;font-family:'Inter',-apple-system,BlinkMacSystemFont,sans-serif}
    html,body{height:100%;overflow:hidden}body{background:var(--bg-outer);background-image:radial-gradient(circle at 50% 0%,#2a2a2a 0%,#141414 70%);height:100vh;padding:20px;color:var(--text-main);overflow:hidden}
    .device-frame{max-width:100%;margin:0 auto;height:calc(100vh - 40px);background:var(--bg-app);border-radius:24px;border:8px solid #2e2e2e;box-shadow:0 30px 80px rgba(0,0,0,.8),inset 0 0 0 1px #3a3a3a;display:flex;overflow:hidden}
    .sidebar{width:74px;min-width:74px;border-right:1px solid #181818;display:flex;flex-direction:column;align-items:center;padding:28px 0 24px;justify-content:space-between;background:#0d0d0d}
    .logo{width:34px;height:34px;display:flex;align-items:center;justify-content:center;margin-bottom:40px}
    .nav-group{display:flex;flex-direction:column;gap:18px;align-items:center;width:100%}
    .nav-item{width:42px;height:42px;border-radius:12px;display:flex;align-items:center;justify-content:center;color:#777;cursor:pointer;border:1px solid transparent;background:transparent}
    .nav-item:hover{color:#fff;background:#1a1a1a}
    .nav-item.active{background:#fff;color:#000;box-shadow:0 4px 14px rgba(255,255,255,.15)}
    .main{flex:1;padding:28px 34px;display:flex;flex-direction:column;gap:20px;overflow:auto;min-height:0}
    .view{display:none;flex-direction:column;gap:20px;min-height:0;flex:1;overflow:hidden}
    .view.active{display:flex;overflow:auto}
    .view-scroll{overflow:auto;min-height:0;flex:1;padding-right:4px}
    .empty-state{padding:28px 20px;border:1px dashed #2f2f2f;border-radius:16px;background:#141414;color:#bdbdbd;text-align:center;margin-top:8px}
    .empty-state .empty-title{font-size:15px;font-weight:600;color:#f0f0f0;margin-bottom:6px}
    .empty-state .empty-sub{font-size:12px;color:#888;line-height:1.6}

    .kpi-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}
    @media(max-width:1000px){.kpi-grid{grid-template-columns:repeat(2,1fr)}}
    .header{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}
    .header h1{font-size:24px;font-weight:600;letter-spacing:-.02em}
    .sub-label{font-size:11px;color:var(--text-muted)}
    .header-right{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
    .search-bar{min-width:260px;height:40px;background:#151515;border:1px solid var(--border);border-radius:999px;display:flex;align-items:center;padding:0 16px;gap:10px;color:var(--text-muted);font-size:13px}
    .profile-pill{height:40px;background:#151515;border:1px solid var(--border);border-radius:999px;display:flex;align-items:center;padding:4px 14px 4px 10px;gap:10px}
    .avatar{width:30px;height:30px;border-radius:50%;background:linear-gradient(135deg,#5b8def,#34d399);display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:700;color:#0b0b0b}
    .profile-name{font-size:12px;font-weight:500;color:#eee}.profile-email{font-size:10px;color:var(--text-muted)}
    .icon-circle{width:40px;height:40px;border-radius:50%;background:#151515;border:1px solid var(--border);display:flex;align-items:center;justify-content:center;color:#ccc}
    .card{background:var(--bg-card);border:1px solid var(--border);border-radius:24px;padding:22px 24px;display:flex;flex-direction:column;position:relative;overflow:hidden}
    .card-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;gap:12px;flex-wrap:wrap}
    .card-title{font-size:17px;font-weight:500;color:#f0f0f0}
    .segmented{display:flex;background:#191919;border:1px solid var(--border);border-radius:999px;padding:3px;font-size:11px;color:var(--text-muted);gap:2px;flex-wrap:wrap}
    .segmented span{padding:6px 12px;border-radius:999px}.segmented span.active{background:#fff;color:#000;font-weight:600}
    .top-row{display:grid;grid-template-columns:1.9fr 1fr;gap:20px}
    @media (max-width:1200px){.top-row{grid-template-columns:1fr}.sidebar{display:none}.device-frame{border-radius:24px}}
    .drop-zone{margin-top:8px;border:1px dashed #3a3a3a;border-radius:18px;background:#161616;padding:26px;text-align:center;cursor:pointer;transition:.2s}
    .drop-zone.drag,.drop-zone:hover{border-color:var(--blue);background:#141922}
    .drop-zone h3{font-size:16px;font-weight:500;margin-bottom:6px;color:#f0f0f0}.drop-zone p{font-size:12px;color:var(--text-muted);line-height:1.5}
    .actions{margin-top:16px;display:flex;gap:10px;flex-wrap:wrap;align-items:center}
    .btn{height:38px;padding:0 16px;border-radius:999px;border:1px solid var(--border-light);background:#191919;color:#eee;font-size:12px;font-weight:500;cursor:pointer}
    .btn:hover{background:#222}.btn-primary{background:#fff;color:#000;border-color:#fff;font-weight:600}.btn-primary:hover{background:#eaeaea}.btn-primary:disabled{opacity:.5;cursor:not-allowed}
    .btn-danger{background:rgba(239,68,68,.12);color:#fca5a5;border-color:rgba(239,68,68,.25)}
    .btn-glow{box-shadow:0 0 0 0 rgba(255,255,255,.45);animation:pulseGlow 1.4s infinite}
    @keyframes pulseGlow{0%{box-shadow:0 0 0 0 rgba(255,255,255,.45)}70%{box-shadow:0 0 0 10px rgba(255,255,255,0)}100%{box-shadow:0 0 0 0 rgba(255,255,255,0)}}
    .project-picked{margin-top:12px;padding:12px 14px;border-radius:14px;background:#141a14;border:1px solid rgba(52,211,153,.25);color:#d7fff1;font-size:13px;display:none}
    .project-picked.show{display:block}
    .scan-progress{margin-top:14px;background:#141414;border:1px solid #232323;border-radius:16px;padding:14px;display:none}
    .scan-progress.show{display:block}
    .scan-progress-head{display:flex;justify-content:space-between;gap:10px;align-items:center;margin-bottom:10px;flex-wrap:wrap}
    .scan-progress-title{font-size:14px;font-weight:600;color:#f0f0f0}
    .scan-progress-sub{font-size:12px;color:#9a9a9a}
    .progress-bar{height:8px;background:#1d1d1d;border:1px solid #2a2a2a;border-radius:999px;overflow:hidden;margin-top:10px}
    .progress-bar > i{display:block;height:100%;width:0%;background:linear-gradient(90deg,#5b8def,#34d399);transition:width .25s ease}
    .scan-steps{margin-top:12px;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;max-height:220px;overflow:auto;padding-right:4px}
    @media(max-width:900px){.scan-steps{grid-template-columns:1fr}}
    .scan-step{display:flex;justify-content:space-between;gap:10px;align-items:center;padding:8px 10px;border-radius:10px;background:#181818;border:1px solid #242424;font-size:12px}
    .scan-step .name{color:#e6e6e6}
    .scan-step .state{font-size:10px;padding:3px 8px;border-radius:999px;border:1px solid #2a2a2a;background:#1f1f1f;color:#aaa;text-transform:lowercase}
    .scan-step .state.running{background:rgba(91,141,239,.14);color:#93b7ff;border-color:rgba(91,141,239,.25)}
    .scan-step .state.success{background:rgba(52,211,153,.12);color:#34d399;border-color:rgba(52,211,153,.2)}
    .scan-step .state.failed{background:rgba(239,68,68,.12);color:#fca5a5;border-color:rgba(239,68,68,.2)}
    .scan-step .state.skipped{background:#1a1a1a;color:#888}
    .scan-step .state.queued{background:#1a1a1a;color:#888}
    .status{margin-top:12px;font-size:12px;color:var(--text-muted);min-height:18px}
    .error{margin-top:12px;padding:10px 12px;border-radius:12px;background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.25);color:#fca5a5;font-size:12px}
    .hidden{display:none !important}
    .pipeline{display:grid;grid-template-columns:repeat(2,1fr);gap:12px;margin-top:6px}
    @media (max-width:700px){.pipeline{grid-template-columns:1fr}}
    .stage{background:#161616;border:1px solid #212121;border-radius:16px;padding:14px}.stage h4{font-size:11px;color:#bbb;margin-bottom:10px;text-transform:uppercase;letter-spacing:.04em}
    .tool-row{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:6px 0;border-bottom:1px solid #1e1e1e;font-size:12px;color:#ddd}.tool-row:last-child{border-bottom:none;padding-bottom:0}
    .pill{padding:4px 8px;border-radius:999px;font-size:10px;font-weight:600;background:#1f1f1f;color:#888;border:1px solid #2a2a2a}.pill.ok{background:rgba(52,211,153,.12);color:#34d399;border-color:rgba(52,211,153,.2)}.pill.off{background:#1a1a1a;color:#666;border-color:#252525}
    .summary-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}
    @media (max-width:1300px){.summary-grid{grid-template-columns:repeat(4,1fr)}}@media (max-width:700px){.summary-grid{grid-template-columns:repeat(2,1fr)}}
    .stat-card{background:#161616;border:1px solid var(--border);border-radius:18px;padding:16px}.stat-card .label{font-size:11px;color:var(--text-muted);margin-bottom:10px;text-transform:uppercase;letter-spacing:.03em}.stat-card .value{font-size:28px;font-weight:600;color:#fff}
    .stat-card.sev-CRITICAL .value{color:#991b1b}.stat-card.sev-HIGH .value{color:#ef4444}.stat-card.sev-MEDIUM .value{color:#facc15}.stat-card.sev-LOW .value{color:#60a5fa}.stat-card.sev-INFO .value{color:#a3a3a3}
    .download-bar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;background:#161616;border:1px solid var(--border);border-radius:16px;padding:14px 16px}.download-bar .dl-title{font-size:13px;font-weight:500;color:#eee;margin-right:6px}
    .charts-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:20px}@media (max-width:1100px){.charts-grid{grid-template-columns:1fr}}
    .chart-card{background:var(--bg-card);border:1px solid var(--border);border-radius:24px;padding:20px;position:relative}.chart-card h3{font-size:15px;font-weight:500;color:#f0f0f0;margin-bottom:14px}
    .chart-wrap{position:relative;height:300px;cursor:zoom-in}.chart-wrap.tall{height:340px}
    .chart-card .zoom-btn{position:absolute;top:14px;right:14px;height:30px;padding:0 10px;border-radius:999px;border:1px solid var(--border-light);background:#191919;color:#bbb;font-size:11px;cursor:pointer;z-index:2}.chart-card .zoom-btn:hover{background:#222;color:#fff}
    .filters{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px}
    .input,select{height:38px;background:#171717;border:1px solid var(--border);color:#eee;border-radius:999px;padding:0 14px;font-size:12px;outline:none}.input{min-width:260px;border-radius:12px}
    select{appearance:none;-webkit-appearance:none;-moz-appearance:none;padding-right:34px;background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 24 24' fill='none' stroke='%23bdbdbd' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpolyline points='6 9 12 15 18 9'/%3E%3C/svg%3E");background-repeat:no-repeat;background-position:right 12px center;background-size:12px;cursor:pointer}
    select:hover{border-color:#3a3a3a;background-color:#1b1b1b}
    select:focus{border-color:#4a4a4a}
    select option{background:#171717;color:#eee}
    /* themed scrollbars */
    *{scrollbar-width:thin;scrollbar-color:#3a3a3a #141414}
    *::-webkit-scrollbar{width:10px;height:10px}
    *::-webkit-scrollbar-track{background:#141414;border-radius:999px}
    *::-webkit-scrollbar-thumb{background:#3a3a3a;border-radius:999px;border:2px solid #141414}
    *::-webkit-scrollbar-thumb:hover{background:#555}
    .table-wrap{overflow:auto;max-height:520px;border:1px solid #1f1f1f;border-radius:16px;background:#141414}
    table{width:100%;border-collapse:collapse;font-size:12px;min-width:1050px}th,td{padding:12px 12px;border-bottom:1px solid #1d1d1d;text-align:left;vertical-align:top}th{color:#bbb;font-size:10px;text-transform:uppercase;letter-spacing:.04em;background:#161616;position:sticky;top:0;z-index:1}td{color:#d4d4d4;word-break:break-word;overflow-wrap:anywhere;white-space:normal}
    .muted{color:var(--text-muted);font-size:11px}code{background:#1d1d1d;color:#d4d4d4;padding:2px 6px;border-radius:6px;font-size:11px;border:1px solid #2a2a2a;word-break:break-word;overflow-wrap:anywhere;white-space:normal}
    .sev-tag{display:inline-block;font-size:10px;font-weight:700;padding:4px 8px;border-radius:999px;margin-right:8px}
    .sev-tag.CRITICAL{background:rgba(127,29,29,.22);color:#fca5a5}.sev-tag.HIGH{background:rgba(239,68,68,.14);color:#fca5a5}.sev-tag.MEDIUM{background:rgba(250,204,21,.14);color:#facc15}.sev-tag.LOW{background:rgba(96,165,250,.14);color:#93c5fd}.sev-tag.INFO,.sev-tag.UNKNOWN{background:#1f1f1f;color:#a3a3a3}
    .results{display:grid;gap:14px}.tool-card{background:#161616;border:1px solid var(--border);border-radius:18px;overflow:hidden}.tool-head{padding:14px 16px;border-bottom:1px solid #202020;display:flex;justify-content:space-between;gap:10px;align-items:center;flex-wrap:wrap}
    .tool-name{font-weight:600;font-size:14px;color:#f0f0f0}
    .badge{font-size:10px;padding:4px 8px;border-radius:999px;border:1px solid #2a2a2a;background:#1f1f1f;color:#aaa;font-weight:600;text-transform:lowercase}
    .badge.success{background:rgba(52,211,153,.12);color:#34d399;border-color:rgba(52,211,153,.2)}.badge.failed{background:rgba(239,68,68,.12);color:#fca5a5;border-color:rgba(239,68,68,.2)}.badge.skipped{background:#1a1a1a;color:#888}
    .finding{padding:14px 16px;border-bottom:1px solid #1e1e1e}.finding:last-child{border-bottom:none}.finding .title{font-weight:500;color:#f3f3f3;font-size:13px;line-height:1.5}.finding .meta{color:var(--text-muted);font-size:12px;line-height:1.8;margin-top:8px}.finding .meta strong{color:#cfcfcf;font-weight:500}
    .finding-top{display:flex;justify-content:space-between;gap:10px;align-items:flex-start}.finding-top .title{flex:1}
    .empty{padding:16px;color:var(--text-muted);font-size:12px}.section-title{font-size:18px;font-weight:600;color:#f0f0f0;margin-top:4px}.report-meta{font-size:12px;color:var(--text-muted);line-height:1.8}
    .link-btn{background:transparent;border:none;color:#8ab4ff;cursor:pointer;font-size:12px;padding:0;text-decoration:underline}
    .small-btn.more-info{background:#1a2233;border-color:#2b3f66;color:#9cc0ff}.small-btn.more-info:hover{background:#22304a;color:#cfe2ff}
    .small-btn{height:32px;padding:0 12px;border-radius:999px;border:1px solid var(--border-light);background:#191919;color:#eee;font-size:11px;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center}.small-btn:hover{background:#222}
    .copy-mini{height:28px;padding:0 10px;border-radius:999px;border:1px solid #2d2d2d;background:#1a1a1a;color:#cfcfcf;font-size:10px;cursor:pointer}.copy-mini:hover{background:#242424;color:#fff}
    .history-list{display:grid;gap:10px}.history-item{background:#161616;border:1px solid #222;border-radius:14px;padding:14px;display:flex;justify-content:space-between;gap:12px;align-items:flex-start;flex-wrap:wrap}
    .history-meta{font-size:12px;color:var(--text-muted);line-height:1.7}.history-title{font-size:13px;font-weight:600;color:#f0f0f0;margin-bottom:4px}.history-actions{display:flex;gap:8px;flex-wrap:wrap}
    .finding-highlight{outline:1px solid #5b8def;box-shadow:0 0 0 3px rgba(91,141,239,.15)}
    .zoom-modal{position:fixed;inset:0;background:rgba(0,0,0,.72);display:flex;align-items:center;justify-content:center;padding:24px;z-index:9999}.zoom-modal.hidden{display:none !important}
    .zoom-modal-inner{width:min(1200px,96vw);height:min(86vh,900px);background:#121212;border:1px solid #2a2a2a;border-radius:20px;box-shadow:0 20px 60px rgba(0,0,0,.6);display:flex;flex-direction:column;overflow:hidden}
    .zoom-modal-head{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:14px 16px;border-bottom:1px solid #222}.zoom-title{font-size:15px;font-weight:600;color:#f0f0f0}
    .zoom-modal-body{flex:1;padding:18px;min-height:0}.zoom-modal-body canvas{width:100% !important;height:100% !important}
  </style>
</head>
<body>
  <div class="device-frame">
    <aside class="sidebar">
      <div>
        <div class="nav-group" style="margin-top:8px;">
          <button class="nav-item active" data-nav="home" title="Home"><svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M12 3l9 8h-3v9h-5v-6h-2v6H6v-9H3l9-8z"/></svg></button>
          <button class="nav-item" data-nav="history" title="Scan history"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/></svg></button>
        </div>
      </div>

    </aside>
    <main class="main">
      <header class="header">
        <div style="display:flex;align-items:center;gap:14px;">
          <div class="avatar" style="width:42px;height:42px;background:#111;border:1px solid #2a2a2a;box-shadow:none;">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <circle cx="12" cy="12" r="8.5" stroke="rgba(255,255,255,0.9)" stroke-width="1.4"/>
              <circle cx="12" cy="12" r="5.5" stroke="rgba(255,255,255,0.65)" stroke-width="1.2"/>
              <circle cx="12" cy="12" r="2.5" stroke="rgba(255,255,255,0.65)" stroke-width="1.1"/>
              <path d="M12 12 L12 3.5 A8.5 8.5 0 0 1 18.8 7.2 Z" fill="rgba(255,255,255,0.12)" stroke="rgba(255,255,255,0.35)" stroke-width="0.8"/>
              <path d="M12 12L18.8 7.2" stroke="#ffffff" stroke-width="1.6" stroke-linecap="round"/>
              <circle cx="12" cy="12" r="1" fill="#ffffff"/>
              <circle cx="16.6" cy="9.1" r="1" fill="#ffffff"/>
            </svg>
          </div>
          <div>
            <h1>SentinelScan</h1>
            <div class="sub-label" style="margin-top:4px;">Local SAST / SCA / Secrets / IaC security scanner</div>
          </div>
        </div>
        <div id="scanTime" class="sub-label" style="text-align:right;"></div>
      </header>

      <section class="top-row" id="homeSection">
        <div class="card">
          <div class="card-header"><div><div class="card-title">Scan Workspace</div><div class="sub-label" style="margin-top:4px;">Drop a folder or ZIP. All scans run locally.</div></div></div>
          <div id="drop" class="drop-zone">
            <h3>Drop your project folder here</h3>
            <p>Or choose a folder / ZIP. SentinelScan runs the full static-analysis pipeline.</p>
            <div class="actions" style="justify-content:center;">
              <button id="pickFolder" type="button" class="btn">Choose Folder</button>
              <button id="pickZip" type="button" class="btn">Choose ZIP</button>
            </div>
            <input id="folderInput" type="file" webkitdirectory directory multiple class="hidden" />
            <input id="zipInput" type="file" accept=".zip" class="hidden" />
          </div>
          <div id="selected" class="status">No folder selected.</div>
          <div id="projectPicked" class="project-picked"></div>
          <div class="actions">
            <button id="scanBtn" class="btn btn-primary" disabled>Run Scan</button>
            <select id="scanProfile" title="Scan profile">
              <option value="full">Profile: Full scan</option>
              <option value="secrets">Profile: Secrets only</option>
              <option value="sast">Profile: SAST only</option>
              <option value="sca">Profile: SCA / Dependencies</option>
              <option value="iac">Profile: IaC / Config</option>
            </select>
            <span class="sub-label">No source code is uploaded. Reports: PDF / HTML / JSON. Standards: OWASP Top 10:2025, ASVS v5.0.0, WSTG v4.2, MITRE ATT&CK, CWE, MASVS v2.</span>
          </div>
          <div id="scanProgress" class="scan-progress">
            <div class="scan-progress-head">
              <div>
                <div class="scan-progress-title">Scan progress</div>
                <div id="scanProgressSub" class="scan-progress-sub">Waiting...</div>
              </div>
              <div id="scanProgressCount" class="sub-label">0/0</div>
            </div>
            <div class="progress-bar"><i id="scanProgressBar"></i></div>
            <div id="scanSteps" class="scan-steps"></div>
          </div>
          <div id="error" class="error hidden"></div>
          <div id="jsError" class="error hidden"></div>
          <div id="meta" class="report-meta" style="margin-top:14px;"></div>
        </div>
        <div class="card">
          <div class="card-header"><div><div class="card-title">Scan Pipeline</div><div class="sub-label" style="margin-top:4px;">Tools auto-detected from PATH and SentinelScan/bin</div></div></div>
          <div class="pipeline" id="pipeline">
            <div class="stage"><h4>Secrets</h4>{% for t in tools %}{% if t.category == 'secrets' %}<div class="tool-row"><span>{{t.name}}</span><span class="pill {{ 'ok' if t.installed else 'off' }}">{{ 'ready' if t.installed else 'missing' }}</span></div>{% endif %}{% endfor %}</div>
            <div class="stage"><h4>SAST (Code)</h4>{% for t in tools %}{% if t.category == 'sast' %}<div class="tool-row"><span>{{t.name}}</span><span class="pill {{ 'ok' if t.installed else 'off' }}">{{ 'ready' if t.installed else 'missing' }}</span></div>{% endif %}{% endfor %}</div>
            <div class="stage"><h4>SCA (Dependencies)</h4>{% for t in tools %}{% if t.category == 'sca' %}<div class="tool-row"><span>{{t.name}}</span><span class="pill {{ 'ok' if t.installed else 'off' }}">{{ 'ready' if t.installed else 'missing' }}</span></div>{% endif %}{% endfor %}</div>
            <div class="stage"><h4>IaC / Config</h4>{% for t in tools %}{% if t.category in ('iac','config') %}<div class="tool-row"><span>{{t.name}}</span><span class="pill {{ 'ok' if t.installed else 'off' }}">{{ 'ready' if t.installed else 'missing' }}</span></div>{% endif %}{% endfor %}</div>
          </div>
        </div>
      </section>

      <div id="noScanSummary" class="empty-state" style="margin-top:0;"><div class="empty-title">No scan results yet</div><div class="empty-sub">Run a scan to see severity summary, charts, findings, and reports.</div></div>
      <div id="summary" class="summary-grid hidden"></div>
      <div id="scanMessage" class="hidden" style="margin-top:0;padding:16px 18px;border-radius:16px;border:1px solid rgba(52,211,153,.25);background:rgba(52,211,153,.08);color:#d7fff1;font-size:13px;"></div>

      <div id="downloadBar" class="download-bar hidden">
        <span class="dl-title">Download report</span>
        <button id="pdfBtn" type="button" class="btn btn-danger">Download PDF</button>
        <button id="htmlBtn" type="button" class="btn">Download HTML</button>
        <button id="jsonBtn" type="button" class="btn">Download JSON</button>
        <button id="copySummaryBtn" type="button" class="btn">Copy summary</button>
        <button id="copyAllBtn" type="button" class="btn">Copy all findings</button>
      </div>

      <div id="chartsArea" class="hidden">
        <div class="section-title" id="chartsTitle">Security Charts</div>
        <div id="noScanCharts" class="empty-state"><div class="empty-title">No scan results yet</div><div class="empty-sub">Run a scan to see security charts.</div></div>
        <div class="charts-grid" id="chartsGrid" style="margin-top:14px;">
          <div class="chart-card"><button class="zoom-btn" data-zoom="sevChart" data-title="Severity Distribution">Zoom</button><h3>Severity Distribution</h3><div class="chart-wrap" data-zoom="sevChart" data-title="Severity Distribution"><canvas id="sevChart"></canvas></div></div>
          <div class="chart-card"><button class="zoom-btn" data-zoom="toolChart" data-title="Findings by Tool">Zoom</button><h3>Findings by Tool</h3><div class="chart-wrap" data-zoom="toolChart" data-title="Findings by Tool"><canvas id="toolChart"></canvas></div></div>
          <div class="chart-card"><button class="zoom-btn" data-zoom="catChart" data-title="Findings by Category">Zoom</button><h3>Findings by Category</h3><div class="chart-wrap" data-zoom="catChart" data-title="Findings by Category"><canvas id="catChart"></canvas></div></div>
          <div class="chart-card"><button class="zoom-btn" data-zoom="owaspChart" data-title="OWASP Top 10:2025 Mapping">Zoom</button><h3>OWASP Top 10:2025 Mapping</h3><div class="chart-wrap" data-zoom="owaspChart" data-title="OWASP Top 10:2025 Mapping"><canvas id="owaspChart"></canvas></div></div>
          <div class="chart-card"><button class="zoom-btn" data-zoom="fileChart" data-title="Top Affected Files">Zoom</button><h3>Top Affected Files</h3><div class="chart-wrap tall" data-zoom="fileChart" data-title="Top Affected Files"><canvas id="fileChart"></canvas></div></div>
          <div class="chart-card"><button class="zoom-btn" data-zoom="ruleChart" data-title="Top Rules / Vulnerability Types">Zoom</button><h3>Top Rules / Vulnerability Types</h3><div class="chart-wrap tall" data-zoom="ruleChart" data-title="Top Rules / Vulnerability Types"><canvas id="ruleChart"></canvas></div></div>
        </div>
        <div class="section-title" style="margin-top:22px;" id="findingsSection">Findings Table</div>
        <div id="noScanFindings" class="empty-state"><div class="empty-title">No scan results yet</div><div class="empty-sub">Run a scan to see findings here.</div></div>
        <div class="card" id="findingsCard" style="margin-top:14px;">
          <div class="filters">
            <input id="searchBox" type="text" class="input" placeholder="Search title/file/rule/CVE..." />
            <select id="sevFilter"><option value="">All severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option><option>UNKNOWN</option></select>
            <select id="toolFilter"><option value="">All tools</option></select>
            <select id="catFilter"><option value="">All categories</option></select>
            <select id="owaspFilter"><option value="">All OWASP</option></select>
            <select id="sortFilter"><option value="sev">Sort: Critical -> Info</option><option value="sev-asc">Sort: Info -> Critical</option><option value="tool">Sort: Tool</option><option value="file">Sort: File</option></select>
          </div>
          <div class="table-wrap"><table><thead><tr><th>Severity</th><th>Tool</th><th>Category</th><th>Title / Rule</th><th>File</th><th>OWASP</th><th>CWE</th><th>Action</th></tr></thead><tbody id="findingsTable"></tbody></table></div>
        </div>
      </div>

      <div class="section-title" id="historySection">Scan History</div>
      <div class="card">
        <div class="card-header"><div><div class="card-title">Previous Scans</div><div class="sub-label" style="margin-top:4px;">Each scan is saved locally with JSON + HTML report.</div></div><div style="display:flex;gap:8px;"><button id="refreshHistoryBtn" type="button" class="btn">Refresh</button><button id="clearHistoryBtn" type="button" class="btn btn-danger">Clear history</button></div></div>
        <div id="historyList" class="history-list"><div class="empty">No scan history yet.</div></div>
      </div>

      <div class="section-title" id="detailsSection">Findings &amp; PoC Evidence</div>
      <div id="noScanDetails" class="empty-state"><div class="empty-title">No scan results yet</div><div class="empty-sub">Run a scan to see detailed findings.</div></div>
      <div class="filters" id="detailsFilters">
        <select id="detailSort"><option value="sev">Sort: Critical -> Info</option><option value="sev-asc">Sort: Info -> Critical</option><option value="tool">Sort: Tool</option><option value="file">Sort: File</option></select>
        <select id="detailToolFilter"><option value="">All tools</option></select>
        <select id="detailSevFilter"><option value="">All severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option><option>UNKNOWN</option></select>
      </div>
      <div id="results" class="results"></div>
    </main>
  </div>

  <div id="zoomModal" class="zoom-modal hidden" aria-hidden="true">
    <div class="zoom-modal-inner">
      <div class="zoom-modal-head"><div id="zoomTitle" class="zoom-title">Chart</div><button id="zoomClose" type="button" class="btn">Close</button></div>
      <div class="zoom-modal-body"><canvas id="zoomCanvas"></canvas></div>
    </div>
  </div>

<script>
(function(){
  function showJsError(msg){ try{ var el=document.getElementById('jsError'); if(!el) return; el.textContent='UI error: '+msg; el.classList.remove('hidden'); }catch(e){} }
  window.addEventListener('error', function(e){ showJsError((e&&e.message)?e.message:String(e)); });
  window.addEventListener('unhandledrejection', function(e){ var r=e&&e.reason; showJsError((r&&r.message)?r.message:String(r)); });

  function init(){
    const $ = (id)=>document.getElementById(id);
    const drop=$('drop'), folderInput=$('folderInput'), zipInput=$('zipInput'), pickFolder=$('pickFolder'), pickZip=$('pickZip'), scanBtn=$('scanBtn');
    const selected=$('selected'), resultsEl=$('results'), summaryEl=$('summary'), errorEl=$('error'), metaEl=$('meta'), chartsArea=$('chartsArea'), scanTime=$('scanTime');
    const downloadBar=$('downloadBar'), pdfBtn=$('pdfBtn'), htmlBtn=$('htmlBtn'), jsonBtn=$('jsonBtn'), historyList=$('historyList');
    let charts=[], chartById={}, zoomChart=null, lastReport=null, mode=null, folderFiles=[], zipFile=null;

    const sevRank={CRITICAL:0,HIGH:1,MEDIUM:2,LOW:3,INFO:4,UNKNOWN:5};
    const sevVal=(s)=> (sevRank[(s||'UNKNOWN').toUpperCase()] ?? 9);
    function sortFindings(arr, mode='sev'){
      const out=[...arr];
      if(mode==='sev-asc') out.sort((a,b)=>sevVal(b.severity)-sevVal(a.severity) || (a.tool||'').localeCompare(b.tool||''));
      else if(mode==='tool') out.sort((a,b)=>(a.tool||'').localeCompare(b.tool||'') || sevVal(a.severity)-sevVal(b.severity));
      else if(mode==='file') out.sort((a,b)=>(a.file_path||'').localeCompare(b.file_path||'') || sevVal(a.severity)-sevVal(b.severity));
      else out.sort((a,b)=>sevVal(a.severity)-sevVal(b.severity) || (a.tool||'').localeCompare(b.tool||'') || (a.file_path||'').localeCompare(b.file_path||''));
      return out;
    }
    function setError(msg){ if(!errorEl) return; errorEl.textContent=msg||''; errorEl.classList.toggle('hidden', !msg); }
    function setStatus(msg){ if(selected) selected.textContent=msg; }
    function esc(s){ return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
    function countBy(arr, keyFn){ const m={}; for(const it of arr){ const k=keyFn(it)||'Unknown'; m[k]=(m[k]||0)+1; } return m; }
    function topEntries(obj, n=10){ return Object.entries(obj).sort((a,b)=>b[1]-a[1]).slice(0,n); }
    function saveBlob(blob, filename){ const url=window.URL.createObjectURL(blob); const a=document.createElement('a'); a.href=url; a.download=filename; document.body.appendChild(a); a.click(); a.remove(); window.URL.revokeObjectURL(url); }
    function copyText(text, btn){ const done=()=>{ if(btn){ const old=btn.textContent; btn.textContent='Copied!'; setTimeout(()=>btn.textContent=old,1200); } }; if(navigator.clipboard&&navigator.clipboard.writeText){ navigator.clipboard.writeText(text).then(done).catch(()=>{ fallbackCopy(text); done(); }); } else { fallbackCopy(text); done(); } }
    function fallbackCopy(text){ const ta=document.createElement('textarea'); ta.value=text; ta.style.position='fixed'; ta.style.left='-9999px'; document.body.appendChild(ta); ta.select(); try{ document.execCommand('copy'); }catch(e){} ta.remove(); }
    function findingToText(f,i){ const n=(i!=null)?(i+1)+'. ':''; return `${n}[${f.severity||'UNKNOWN'}] (${f.tool||''}) ${f.title||f.rule_id||'Finding'}\nFile: ${f.file_path||''}${f.line?':'+f.line:''}\nRule: ${f.rule_id||''}\nCWE: ${f.cwe||''}\nOWASP: ${f.owasp_top10||''}\nMITRE: ${(f.mitre_attack||[]).join(', ')}\nASVS: ${f.asvs||''}\nWSTG: ${f.wstg||''}\nMASVS: ${f.masvs||''}\nDetails: ${f.message||''}${f.code_snippet ? '\nPoC Code:\n'+String(f.code_snippet) : ''}`; }

    function resetResults(){
      if(resultsEl) resultsEl.innerHTML='';
      if(summaryEl){ summaryEl.innerHTML=''; summaryEl.classList.add('hidden'); }
      if(chartsArea) chartsArea.classList.add('hidden');
      if(downloadBar) downloadBar.classList.add('hidden');
      if(metaEl) metaEl.textContent='';
      if(scanTime) scanTime.textContent='Static Analysis Dashboard';
      charts.forEach(c=>{try{c.destroy();}catch(e){}});
      charts=[]; chartById={}; if(zoomChart){try{zoomChart.destroy();}catch(e){} zoomChart=null;}
      lastReport=null; window.__lastReport=null; window.__flatFindings=[]; window.__visibleFindings=[];
      const tbody=$('findingsTable'); if(tbody) tbody.innerHTML='';
      const sm=$('scanMessage'); if(sm){ sm.textContent=''; sm.classList.add('hidden'); sm.style.display='none'; }
      const prog=$('scanProgress'); if(prog) prog.classList.remove('show');
      const pbar=$('scanProgressBar'); if(pbar) pbar.style.width='0%';
      const psub=$('scanProgressSub'); if(psub) psub.textContent='Waiting...';
      const pcount=$('scanProgressCount'); if(pcount) pcount.textContent='0/0';
      const steps=$('scanSteps'); if(steps) steps.innerHTML='';
    }

    function setActiveNav(name){ document.querySelectorAll('[data-nav]').forEach(n=>n.classList.toggle('active', n.dataset.nav===name)); }
    function showView(name){
      setActiveNav(name);
      const hasReport = !!window.__lastReport;
      const home=$('homeSection'); const summary=$('summary'); const chartsArea=$('chartsArea');
      const chartsTitle=$('chartsTitle'); const chartsGrid=$('chartsGrid');
      const noScanCharts=$('noScanCharts'); const noScanFindings=$('noScanFindings'); const noScanDetails=$('noScanDetails');
      const findingsSec=$('findingsSection'); const findingsCard=$('findingsCard');
      const historySec=$('historySection'); const historyPanel=$('historyList')?.closest('.card');
      const detailsSec=$('detailsSection'); const detailsFilters=$('detailsFilters') || $('detailSort')?.closest('.filters'); const results=$('results');
      const downloadBar=$('downloadBar'); const noScanSummary=$('noScanSummary'); const scanMessage=$('scanMessage');

      [home,summary,noScanSummary,scanMessage,chartsArea,chartsTitle,chartsGrid,noScanCharts,noScanFindings,noScanDetails,findingsSec,findingsCard,historySec,historyPanel,detailsSec,detailsFilters,results,downloadBar].forEach(el=>{ if(!el) return; el.style.display='none'; });

      if(name==='history'){
        if(historySec) historySec.style.display='';
        if(historyPanel) historyPanel.style.display='';
        loadHistory();
        window.__currentView = 'history';
        return;
      }

      // HOME: show everything in one place
      window.__currentView = 'home';
      if(home) home.style.display='';

      if(hasReport){
        if(summary){ summary.classList.remove('hidden'); summary.style.display=''; }
        if(noScanSummary) noScanSummary.style.display='none';
        if(scanMessage && (window.__lastReport.total_findings||0)===0){ scanMessage.classList.remove('hidden'); scanMessage.style.display=''; }
        if(downloadBar){ downloadBar.classList.remove('hidden'); downloadBar.style.display=''; }

        if(chartsArea){ chartsArea.classList.remove('hidden'); chartsArea.style.display=''; }
        if(chartsTitle) chartsTitle.style.display='';
        if(chartsGrid) chartsGrid.style.display='';
        if(noScanCharts) noScanCharts.style.display='none';

        if(findingsSec) findingsSec.style.display='';
        if(findingsCard) findingsCard.style.display='';
        if(noScanFindings) noScanFindings.style.display='none';

        if(detailsSec) detailsSec.style.display='';
        if(detailsFilters) detailsFilters.style.display='';
        if(results) results.style.display='';
        if(noScanDetails) noScanDetails.style.display='none';
      } else {
        if(noScanSummary) noScanSummary.style.display='';
        if(summary) summary.style.display='none';
        if(downloadBar) downloadBar.style.display='none';

        if(chartsArea){ chartsArea.classList.remove('hidden'); chartsArea.style.display=''; }
        if(chartsTitle) chartsTitle.style.display='';
        if(chartsGrid) chartsGrid.style.display='none';
        if(noScanCharts) noScanCharts.style.display='';

        if(findingsSec) findingsSec.style.display='';
        if(findingsCard) findingsCard.style.display='none';
        if(noScanFindings) noScanFindings.style.display='';

        if(detailsSec) detailsSec.style.display='';
        if(detailsFilters) detailsFilters.style.display='none';
        if(results) results.style.display='none';
        if(noScanDetails) noScanDetails.style.display='';
      }
    }

    window.__showView = showView;
    document.querySelectorAll('[data-nav]').forEach(btn=>{
      btn.addEventListener('click', ()=>{ showView(btn.dataset.nav); });
    });

    async function downloadServerReport(path, filename, btn){
      if(!lastReport){ setError('Run a scan first, then download the report.'); return; }
      const old=btn.textContent; btn.disabled=true; btn.textContent='Generating...';
      try{
        const res = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(lastReport)});
        if(!res.ok){ let msg='Report generation failed'; try{ msg=(await res.json()).error||msg; }catch(e){} throw new Error(msg); }
        saveBlob(await res.blob(), filename);
      }catch(err){ setError(err.message||String(err)); }
      finally{ btn.disabled=false; btn.textContent=old; }
    }
    if(pdfBtn) pdfBtn.addEventListener('click', ()=>downloadServerReport('/report/pdf','SentinelScan-Report.pdf',pdfBtn));
    if(htmlBtn) htmlBtn.addEventListener('click', ()=>downloadServerReport('/report/html','SentinelScan-Report.html',htmlBtn));
    if(jsonBtn) jsonBtn.addEventListener('click', ()=>{ if(!lastReport){ setError('Run a scan first.'); return; } saveBlob(new Blob([JSON.stringify(lastReport,null,2)],{type:'application/json'}),'SentinelScan-Report.json'); });
    const copySummaryBtn=$('copySummaryBtn');
    if(copySummaryBtn) copySummaryBtn.addEventListener('click', ()=>{
      if(!lastReport){ setError('Run a scan first.'); return; }
      const sev=lastReport.severity_summary||{};
      copyText([
        `Target: ${lastReport.target_label||lastReport.target||''}`,
        `Total findings: ${lastReport.total_findings||0}`,
        `Critical: ${sev.CRITICAL||0}`, `High: ${sev.HIGH||0}`, `Medium: ${sev.MEDIUM||0}`, `Low: ${sev.LOW||0}`, `Info: ${sev.INFO||0}`,
        `Tools: ${(lastReport.scanner_results||[]).map(s=>`${s.tool}=${s.status}(${s.findings_count||0})`).join(', ')}`
      ].join('\n'), copySummaryBtn);
    });
    const copyAllBtn=$('copyAllBtn');
    if(copyAllBtn) copyAllBtn.addEventListener('click', ()=>{
      const rows=window.__visibleFindings||window.__flatFindings||[];
      if(!rows.length){ setError('No findings to copy.'); return; }
      copyText(rows.map((f,i)=>findingToText(f,i)).join('\n\n---\n\n'), copyAllBtn);
    });

    if(pickFolder) pickFolder.addEventListener('click', (e)=>{ e.preventDefault(); e.stopPropagation(); folderInput && folderInput.click(); });
    if(pickZip) pickZip.addEventListener('click', (e)=>{ e.preventDefault(); e.stopPropagation(); zipInput && zipInput.click(); });
    if(drop) drop.addEventListener('click', (e)=>{ if(e.target && e.target.closest && e.target.closest('button')) return; folderInput && folderInput.click(); });

    function showPicked(name, countText){
      setError(''); resetResults();
      const box=$('projectPicked');
      if(box){ box.innerHTML = '<strong>Project added:</strong> ' + esc(name) + (countText ? ' <span class="muted">(' + esc(countText) + ')</span>' : ''); box.classList.add('show'); }
      if(scanBtn){ scanBtn.disabled=false; scanBtn.classList.add('btn-glow'); }
    }
    if(folderInput) folderInput.addEventListener('change', ()=>{
      folderFiles = Array.from(folderInput.files||[]); zipFile=null; mode='folder';
      if(folderFiles.length){ const root=(folderFiles[0].webkitRelativePath||'folder').split('/')[0] || 'project'; setStatus('Folder ready to scan.'); showPicked(root, folderFiles.length + ' files'); }
    });
    if(zipInput) zipInput.addEventListener('change', ()=>{
      zipFile=(zipInput.files||[])[0]||null; folderFiles=[]; mode='zip';
      if(zipFile){ const name=zipFile.name.replace(/\.zip$/i,'') || zipFile.name; setStatus('ZIP ready to scan.'); showPicked(name, (zipFile.size/1024/1024).toFixed(2) + ' MB ZIP'); }
    });
    if(drop){
      ['dragenter','dragover'].forEach(evt=>drop.addEventListener(evt,e=>{e.preventDefault(); drop.classList.add('drag');}));
      ['dragleave','drop'].forEach(evt=>drop.addEventListener(evt,e=>{e.preventDefault(); drop.classList.remove('drag');}));
      drop.addEventListener('drop', async (e)=>{
        try{
          const items=e.dataTransfer&&e.dataTransfer.items; const files=e.dataTransfer&&e.dataTransfer.files;
          if(files && files.length===1 && files[0].name.toLowerCase().endsWith('.zip')){
            zipFile=files[0]; folderFiles=[]; mode='zip'; setStatus('ZIP ready to scan.'); showPicked(zipFile.name.replace(/\.zip$/i,'') || zipFile.name, (zipFile.size/1024/1024).toFixed(2)+' MB ZIP'); return;
          }
          if(items && items.length && items[0].webkitGetAsEntry){
            const collected=[]; const walkers=[];
            for(const item of items){ const entry=item.webkitGetAsEntry?item.webkitGetAsEntry():null; if(entry) walkers.push(walkEntry(entry,'',collected)); }
            if(walkers.length){ setStatus('Reading dropped folder...'); await Promise.all(walkers); if(collected.length){ folderFiles=collected; zipFile=null; mode='folder'; const root=(collected[0].webkitRelativePath||'folder').split('/')[0] || 'project'; setStatus('Folder ready to scan.'); showPicked(root, collected.length + ' files'); return; } }
          }
          if(files && files.length){
            folderFiles=Array.from(files).map(f=>{ try{ Object.defineProperty(f,'webkitRelativePath',{value:f.webkitRelativePath||f.name,configurable:true}); }catch(e){} return f; });
            zipFile=null; mode='folder'; const root=(folderFiles[0].webkitRelativePath||folderFiles[0].name||'project').split('/')[0] || 'project'; setStatus('Files ready to scan.'); showPicked(root, folderFiles.length + ' files');
          }
        }catch(err){ setError('Drop failed: '+(err.message||String(err))); }
      });
    }
    function walkEntry(entry,path,out){
      return new Promise((resolve)=>{
        if(!entry){ resolve(); return; }
        if(entry.isFile){ entry.file(file=>{ const rel=path?path+'/'+entry.name:entry.name; try{ Object.defineProperty(file,'webkitRelativePath',{value:rel,configurable:true}); }catch(e){} out.push(file); resolve(); }, ()=>resolve()); }
        else if(entry.isDirectory){ const reader=entry.createReader(); const readBatch=()=>{ reader.readEntries(async entries=>{ if(!entries.length){ resolve(); return; } for(const ent of entries) await walkEntry(ent, path?path+'/'+entry.name:entry.name, out); readBatch(); }, ()=>resolve()); }; readBatch(); }
        else resolve();
      });
    }

    function renderProgress(job){
      const prog=$('scanProgress'), sub=$('scanProgressSub'), count=$('scanProgressCount'), bar=$('scanProgressBar'), steps=$('scanSteps');
      if(!prog) return;
      prog.classList.add('show');
      const total = job.total || (job.events||[]).length || 0;
      const done = job.completed || 0;
      const pct = total ? Math.round((done/total)*100) : 0;
      if(count) count.textContent = done + '/' + total;
      if(bar) bar.style.width = pct + '%';
      const running = (job.events||[]).filter(e=>e.status==='running').map(e=>e.tool);
      if(job.status==='done') {
        if(sub) sub.textContent = 'Scan completed for ' + (job.label || job.target_label || 'project') + '.';
      } else if(job.status==='error') {
        if(sub) sub.textContent = 'Scan failed: ' + (job.error || 'Unknown error');
      } else {
        if(sub) sub.textContent = running.length ? ('Running: ' + running.slice(0,4).join(', ') + (running.length>4 ? '...' : '')) : 'Preparing scanners...';
      }
      if(steps){
        steps.innerHTML = (job.events||[]).map(ev=>{
          const st = ev.status || 'queued';
          const dur = ev.duration_ms ? ` in ${(ev.duration_ms/1000).toFixed(1)}s` : '';
          const extra = (st==='success' && ev.findings_count!=null) ? ` (${ev.findings_count} findings${dur})` : (st==='failed' ? ` (error${dur})` : (st==='skipped' ? ` (skipped${dur})` : (st==='running' ? ' (running...)' : '')));
          return `<div class="scan-step"><span class="name">${esc(ev.tool)}</span><span class="state ${esc(st)}">${esc(st)}${extra}</span></div>`;
        }).join('');
      }
    }

    async function pollScan(jobId){
      for(;;){
        const r = await fetch('/scan/status/' + encodeURIComponent(jobId));
        const job = await r.json();
        if(!r.ok) throw new Error(job.error || 'Could not get scan status');
        renderProgress(job);
        if(job.status === 'done'){
          const rr = await fetch('/scan/result/' + encodeURIComponent(jobId));
          const report = await rr.json();
          if(!rr.ok) throw new Error(report.error || 'Scan failed');
          return report;
        }
        if(job.status === 'error') throw new Error(job.error || 'Scan failed');
        await new Promise(res=>setTimeout(res, 800));
      }
    }

    if(scanBtn) scanBtn.addEventListener('click', async ()=>{
      setError('');
      // keep picked project visible, but reset previous results
      const picked = $('projectPicked'); const pickedHtml = picked ? picked.innerHTML : ''; const pickedShow = picked && picked.classList.contains('show');
      resetResults();
      if(picked && pickedShow){ picked.innerHTML = pickedHtml; picked.classList.add('show'); }
      if(!mode){ setError('Select a folder or ZIP first.'); return; }
      scanBtn.disabled=true; scanBtn.classList.remove('btn-glow');
      setStatus('Starting scan...');
      try{
        const fd=new FormData();
        if(mode==='zip') fd.append('zip_file', zipFile);
        else for(const f of folderFiles){ fd.append('files', f, f.webkitRelativePath||f.name); fd.append('paths', f.webkitRelativePath||f.name); }
        const profileEl = $('scanProfile');
        if(profileEl && profileEl.value) fd.append('profile', profileEl.value);
        const startRes = await fetch('/scan/start',{method:'POST', body:fd});
        const startData = await startRes.json();
        if(!startRes.ok) throw new Error(startData.error || 'Scan failed to start');
        setStatus('Scanning... tools are running in parallel.');
        renderProgress({label:startData.label, total:startData.total, completed:0, status:'running', events:[]});
        const report = await pollScan(startData.job_id);
        lastReport=report; window.__lastReport=report;
        renderReport(report);
        setStatus('Scan completed. ' + ((report.total_findings||0)===0 ? 'No vulnerabilities found.' : (report.total_findings + ' findings detected.')));
        loadHistory();
      }catch(err){ setError(err.message||String(err)); setStatus('Scan failed.'); const psub=$('scanProgressSub'); if(psub) psub.textContent='Scan failed.'; }
      finally{ scanBtn.disabled=false; }
    });

    function makeChart(id,type,labels,values,colors,horizontal=false){
      const ctx=$(id); if(!ctx || typeof Chart==='undefined') return null;
      const isPie=(type==='doughnut'||type==='pie'); const grid='rgba(255,255,255,0.08)'; const tick='#a3a3a3';
      const cfg={type, data:{labels,datasets:[{label:'Findings',data:values,backgroundColor:colors,borderColor:isPie?'#121212':colors,borderWidth:isPie?2:1,borderRadius:isPie?0:6}]},
        options:{responsive:true,maintainAspectRatio:false,indexAxis:horizontal?'y':'x',plugins:{legend:{display:isPie,labels:{color:tick,boxWidth:12}}},scales:isPie?{}:{x:{ticks:{autoSkip:false,color:tick},grid:{color:grid}},y:{beginAtZero:true,ticks:{precision:0,color:tick},grid:{color:grid}}}}};
      const c=new Chart(ctx,cfg); charts.push(c); chartById[id]={cfg,chart:c}; return c;
    }
    const sevColors={CRITICAL:'#7f1d1d',HIGH:'#ef4444',MEDIUM:'#facc15',LOW:'#60a5fa',INFO:'#a3a3a3',UNKNOWN:'#6b7280'};
    const palette=['#5b8def','#34d399','#f97316','#a855f7','#facc15','#22d3ee','#ef4444','#818cf8','#4ade80','#f472b6'];

    function openZoom(chartId,title){
      const item=chartById[chartId], modal=$('zoomModal'), canvas=$('zoomCanvas'), titleEl=$('zoomTitle');
      if(!item||!modal||!canvas) return;
      if(titleEl) titleEl.textContent=title||'Chart';
      modal.classList.remove('hidden'); modal.setAttribute('aria-hidden','false');
      if(zoomChart){ try{zoomChart.destroy();}catch(e){} zoomChart=null; }
      const cfg=JSON.parse(JSON.stringify(item.cfg));
      try{
        cfg.options.maintainAspectRatio=false;
        if(cfg.options.plugins&&cfg.options.plugins.legend&&cfg.options.plugins.legend.labels){ cfg.options.plugins.legend.labels.boxWidth=16; cfg.options.plugins.legend.labels.font={size:13}; }
        if(cfg.options.scales){ for(const k of Object.keys(cfg.options.scales)){ const s=cfg.options.scales[k]; if(s&&s.ticks){ s.ticks.font={size:12}; } } }
      }catch(e){}
      if(typeof Chart!=='undefined') zoomChart=new Chart(canvas.getContext('2d'), cfg);
    }
    function closeZoom(){ const modal=$('zoomModal'); if(modal){ modal.classList.add('hidden'); modal.setAttribute('aria-hidden','true'); } if(zoomChart){ try{zoomChart.destroy();}catch(e){} zoomChart=null; } }

    function normalizeOwasp2025(v){
      const m = {
        "A01:2021 - Broken Access Control":"A01:2025 - Broken Access Control",
        "A02:2021 - Cryptographic Failures":"A04:2025 - Cryptographic Failures",
        "A03:2021 - Injection":"A05:2025 - Injection",
        "A04:2021 - Insecure Design":"A06:2025 - Insecure Design",
        "A05:2021 - Security Misconfiguration":"A02:2025 - Security Misconfiguration",
        "A06:2021 - Vulnerable and Outdated Components":"A03:2025 - Software Supply Chain Failures",
        "A07:2021 - Identification and Authentication Failures":"A07:2025 - Authentication Failures",
        "A08:2021 - Software and Data Integrity Failures":"A08:2025 - Software or Data Integrity Failures",
        "A09:2021 - Security Logging and Monitoring Failures":"A09:2025 - Security Logging & Alerting Failures",
        "A10:2021 - Server-Side Request Forgery (SSRF)":"A01:2025 - Broken Access Control"
      };
      const s = String(v||'');
      return m[s] || s;
    }
    function renderReport(data){
      const findings=sortFindings((data.findings||[]).map((f,i)=>({...f,__fid:i,owasp_top10:normalizeOwasp2025(f.owasp_top10)})),'sev');
      window.__flatFindings=findings;
      const sev=data.severity_summary||{};
      if(summaryEl){
        summaryEl.classList.remove('hidden');
        const c=+(sev.CRITICAL||0), h=+(sev.HIGH||0), m=+(sev.MEDIUM||0), l=+(sev.LOW||0), i=+(sev.INFO||0);
        const penalty = c*15 + h*8 + m*3 + l*1 + i*0.2;
        const score = Math.max(0, Math.min(100, Math.round(100 - penalty)));
        const grade = score>=90?'A':score>=75?'B':score>=60?'C':score>=40?'D':'F';
        const risk = (c>0||h>=5)?'HIGH RISK':(h>0||m>0)?'MEDIUM RISK':(l>0||i>0)?'LOW RISK':'CLEAN';
        const ran = (data.scanner_results||[]).filter(s=>s.status==='success').length;
        const totalTools = (data.scanner_results||[]).length;
        const gradeBg = grade==='A'?'#166534':grade==='B'?'#1d4ed8':grade==='C'?'#a16207':grade==='D'?'#c2410c':'#991b1b';
        const riskBg = risk==='HIGH RISK'?'#3a1212':risk==='MEDIUM RISK'?'#3a2a12':risk==='LOW RISK'?'#17301f':'#16301a';
        const riskFg = risk==='HIGH RISK'?'#fda4a4':risk==='MEDIUM RISK'?'#fcd34d':risk==='LOW RISK'?'#86efac':'#86efac';
        summaryEl.innerHTML=
          `<div class="stat-card" style="min-width:260px;background:linear-gradient(180deg,#171717,#121212);border-color:#2a2a2a;">
            <div class="label">AppSec Scorecard (MobSF-style)</div>
            <div style="display:flex;align-items:center;gap:16px;margin-top:10px;">
              <div style="width:78px;height:78px;border-radius:18px;display:flex;align-items:center;justify-content:center;font-size:46px;line-height:1;font-weight:800;color:#fff;background:${gradeBg};box-shadow:0 8px 24px rgba(0,0,0,.35);border:1px solid rgba(255,255,255,.08);">${grade}</div>
              <div>
                <div style="font-size:30px;font-weight:800;color:#fff;line-height:1;">${score}<span style="font-size:14px;color:#9a9a9a;font-weight:600;">/100</span></div>
                <div style="margin-top:8px;display:inline-flex;padding:4px 10px;border-radius:999px;font-size:11px;font-weight:700;background:${riskBg};color:${riskFg};">${risk}</div>
                <div style="margin-top:6px;font-size:11px;color:#9a9a9a;">${esc(data.target_label||'Scanned target')}</div>
              </div>
            </div>
          </div>` +
          [['Critical','CRITICAL'],['High','HIGH'],['Medium','MEDIUM'],['Low','LOW'],['Info','INFO']].map(([label,key])=>`
          <div class="stat-card sev-${key}"><div class="label">${label}</div><div class="value">${sev[key]||0}</div></div>`).join('') +
          `<div class="stat-card"><div class="label">Total Findings</div><div class="value">${data.total_findings||0}</div></div>
           <div class="stat-card"><div class="label">Scanners Ran</div><div class="value">${ran}/${totalTools}</div></div>`;
      }
      const scanMessage=$('scanMessage');
      if(scanMessage){
        if((data.total_findings||0)===0){
          scanMessage.innerHTML='<strong>Scan completed.</strong> No vulnerabilities were found by the tools that ran.'; scanMessage.classList.remove('hidden'); scanMessage.style.display='';
        } else {
          scanMessage.textContent=''; scanMessage.classList.add('hidden'); scanMessage.style.display='none';
        }
      }
      const toolNames = (data.scanner_results||[]).map(s=>s.tool).filter(Boolean);
      const ranNames = (data.scanner_results||[]).filter(s=>s.status==='success').map(s=>s.tool);
      if(metaEl) metaEl.innerHTML = `
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px 16px;">
          <div><strong>Target:</strong> ${esc(data.target_label||'')}</div>
          <div><strong>Generated:</strong> ${esc(new Date().toLocaleString())}</div>
          <div><strong>Profile:</strong> ${esc(data.profile||'full')}</div>
          <div><strong>Total findings:</strong> ${data.total_findings||0}</div>
          <div><strong>Scanners ran:</strong> ${ranNames.length}/${toolNames.length}</div>
          <div><strong>Status:</strong> ${(data.total_findings||0)===0 ? '<span style="color:#86efac;font-weight:700;">No issues detected</span>' : '<span style="color:#fca5a5;font-weight:700;">Issues detected</span>'}</div>
        </div>
        <div style="margin-top:8px;"><strong>Tools:</strong> <span class="muted">${esc(ranNames.join(', ') || 'None')}</span></div>`;
      if(scanTime) scanTime.textContent='Report generated: '+new Date().toLocaleString();
      if(downloadBar) downloadBar.classList.remove('hidden');
      if(chartsArea) chartsArea.classList.remove('hidden');

      const sevLabels=['CRITICAL','HIGH','MEDIUM','LOW','INFO','UNKNOWN'];
      makeChart('sevChart','doughnut',sevLabels,sevLabels.map(k=>sev[k]||0),sevLabels.map(k=>sevColors[k]));
      const toolCounts=countBy(findings,f=>f.tool); const toolLabels=Object.keys(toolCounts);
      makeChart('toolChart','bar',toolLabels,toolLabels.map(k=>toolCounts[k]),toolLabels.map((_,i)=>palette[i%palette.length]));
      const catCounts=countBy(findings,f=>f.category||'other'); const catLabels=Object.keys(catCounts);
      makeChart('catChart','pie',catLabels,catLabels.map(k=>catCounts[k]),catLabels.map((_,i)=>palette[(i+2)%palette.length]));
      const owaspCounts={}; for(const f of findings){ const k=f.owasp_top10||'Unmapped / N/A'; owaspCounts[k]=(owaspCounts[k]||0)+1; }
      const owaspTop=topEntries(owaspCounts,10); makeChart('owaspChart','bar',owaspTop.map(x=>x[0].length>28?x[0].slice(0,28)+'...':x[0]),owaspTop.map(x=>x[1]),owaspTop.map((_,i)=>palette[(i+4)%palette.length]),true);
      const fileCounts={}; for(const f of findings){ const k=(f.file_path||'unknown').replace(/\\/g,'/'); fileCounts[k]=(fileCounts[k]||0)+1; }
      const fileTop=topEntries(fileCounts,10); makeChart('fileChart','bar',fileTop.map(x=>x[0].length>45?'...'+x[0].slice(-45):x[0]),fileTop.map(x=>x[1]),fileTop.map((_,i)=>palette[i%palette.length]),true);
      const ruleCounts={}; for(const f of findings){ const k=(f.rule_id||f.title||'unknown'); ruleCounts[k]=(ruleCounts[k]||0)+1; }
      const ruleTop=topEntries(ruleCounts,10); makeChart('ruleChart','bar',ruleTop.map(x=>x[0].length>45?x[0].slice(0,45)+'...':x[0]),ruleTop.map(x=>x[1]),ruleTop.map((_,i)=>palette[(i+1)%palette.length]),true);

      renderFindingsTable();
      renderDetails();
      if(window.__showView) window.__showView(window.__currentView || 'home');
    }

    function renderFindingsTable(){
      const findings=window.__flatFindings||[];
      const toolFilter=$('toolFilter'), owaspFilter=$('owaspFilter'), catFilter=$('catFilter'), sortFilter=$('sortFilter'), qEl=$('searchBox'), sfEl=$('sevFilter');
      if(!toolFilter||!owaspFilter||!qEl||!sfEl) return;
      const keepTool=toolFilter.value, keepOwasp=owaspFilter.value, keepCat=catFilter?catFilter.value:'';
      toolFilter.innerHTML='<option value="">All tools</option>' + [...new Set(findings.map(f=>f.tool))].filter(Boolean).map(t=>`<option>${esc(t)}</option>`).join('');
      owaspFilter.innerHTML='<option value="">All OWASP</option>' + [...new Set(findings.map(f=>f.owasp_top10).filter(Boolean))].map(t=>`<option>${esc(t)}</option>`).join('');
      if(catFilter) catFilter.innerHTML='<option value="">All categories</option>' + [...new Set(findings.map(f=>f.category).filter(Boolean))].map(t=>`<option>${esc(t)}</option>`).join('');
      toolFilter.value=keepTool; owaspFilter.value=keepOwasp; if(catFilter) catFilter.value=keepCat;

      const renderTable=()=>{
        const q=(qEl.value||'').toLowerCase(); const sf=sfEl.value; const tf=toolFilter.value; const of=owaspFilter.value; const cf=catFilter?catFilter.value:''; const sortMode=sortFilter?sortFilter.value:'sev';
        const rows=sortFindings(findings.filter(f=>{
          if(sf && f.severity!==sf) return false;
          if(tf && f.tool!==tf) return false;
          if(of && (f.owasp_top10||'')!==of) return false;
          if(cf && (f.category||'')!==cf) return false;
          if(q){ const hay=[f.title,f.rule_id,f.file_path,f.message,f.cwe,f.owasp_top10,(f.mitre_attack||[]).join(' ')].join(' ').toLowerCase(); if(!hay.includes(q)) return false; }
          return true;
        }), sortMode).slice(0,1000);
        window.__visibleFindings=rows;
        const tbody=$('findingsTable'); if(!tbody) return;
        tbody.innerHTML = rows.map((f,idx)=>{
          const fid=f.__fid ?? idx;
          return `<tr>
            <td><span class="sev-tag ${esc(f.severity||'UNKNOWN')}">${esc(f.severity||'UNKNOWN')}</span></td>
            <td>${esc(f.tool||'')}</td>
            <td>${esc(f.category||'')}</td>
            <td><div style="font-weight:600;color:#f3f3f3;">${esc(f.title||'')}</div><div class="muted">${esc(f.rule_id||'')}</div></td>
            <td><code>${esc((f.file_path||'') + (f.line?':'+f.line:''))}</code></td>
            <td>${esc(f.owasp_top10||'')}</td>
            <td>${esc(f.cwe||'')}</td>
            <td style="white-space:nowrap;"><button class="small-btn more-info" data-goto="finding-${esc(fid)}">More info</button> <button class="copy-mini" data-copy-fid="${esc(fid)}">Copy</button></td>
          </tr>`;
        }).join('') || `<tr><td colspan="8" class="muted">${(window.__flatFindings && window.__flatFindings.length===0) ? 'Scan completed. No vulnerabilities found.' : 'No matching findings for current filters.'}</td></tr>`;

        tbody.querySelectorAll('[data-copy-fid]').forEach(btn=>{
          btn.onclick=(e)=>{ e.preventDefault(); const fid=Number(btn.getAttribute('data-copy-fid')); const f=(window.__flatFindings||[]).find(x=>Number(x.__fid)===fid); if(f) copyText(findingToText(f), btn); };
        });
        tbody.querySelectorAll('[data-goto]').forEach(btn=>{
          btn.onclick=()=>{
            const id=btn.dataset.goto;
            // ensure details are visible on home
            showView('home');
            let el=document.getElementById(id);
            if(!el){ const ds=$('detailSevFilter'); const dt=$('detailToolFilter'); if(ds) ds.value=''; if(dt) dt.value=''; renderDetails(); showView('home'); el=document.getElementById(id); }
            if(el){ setTimeout(()=>{ el.scrollIntoView({behavior:'smooth',block:'start'}); el.classList.add('finding-highlight'); setTimeout(()=>el.classList.remove('finding-highlight'),1400); }, 60); }
          };
        });
      };
      qEl.oninput=renderTable; sfEl.onchange=renderTable; toolFilter.onchange=renderTable; owaspFilter.onchange=renderTable; if(catFilter) catFilter.onchange=renderTable; if(sortFilter) sortFilter.onchange=renderTable;
      renderTable();
    }

    function renderDetails(){
      const data=window.__lastReport; if(!data||!resultsEl) return;
      const sortMode=$('detailSort')?$('detailSort').value:'sev'; const toolF=$('detailToolFilter')?$('detailToolFilter').value:''; const sevF=$('detailSevFilter')?$('detailSevFilter').value:'';
      const allFindings=(window.__flatFindings&&window.__flatFindings.length)?window.__flatFindings:(data.findings||[]).map((f,i)=>({...f,__fid:i}));
      const detailToolFilter=$('detailToolFilter');
      if(detailToolFilter){ const keep=detailToolFilter.value; detailToolFilter.innerHTML='<option value="">All tools</option>' + [...new Set(allFindings.map(f=>f.tool))].filter(Boolean).map(t=>`<option>${esc(t)}</option>`).join(''); detailToolFilter.value=keep||toolF; }

      const grouped={};
      for(const sr of (data.scanner_results||[])){ if(toolF && sr.tool!==toolF) continue; grouped[sr.tool]={sr, findings:[]}; }
      for(const f of allFindings){ if(toolF && f.tool!==toolF) continue; if(sevF && f.severity!==sevF) continue; if(!grouped[f.tool]) grouped[f.tool]={sr:{tool:f.tool,status:'success',findings_count:0}, findings:[]}; grouped[f.tool].findings.push(f); }
      for(const k of Object.keys(grouped)) grouped[k].findings=sortFindings(grouped[k].findings, sortMode);
      const toolOrder=Object.keys(grouped).sort((a,b)=>{ const fa=grouped[a].findings[0], fb=grouped[b].findings[0]; const sa=fa?sevVal(fa.severity):99, sb=fb?sevVal(fb.severity):99; if(sa!==sb) return sa-sb; return a.localeCompare(b); });

      resultsEl.innerHTML = toolOrder.map(tool=>{
        const g=grouped[tool], sr=g.sr, sf=g.findings;
        return `<div class="tool-card" id="tool-${esc(tool)}">
          <div class="tool-head">
            <div><span class="tool-name">${esc(sr.tool)}</span> <span class="muted"> | ${esc(sf.length)} finding(s)${(sr.findings_count!=null && sr.findings_count!==sf.length)?` (of ${esc(sr.findings_count)})`:''}</span></div>
            <div style="display:flex;gap:8px;align-items:center;"><button class="copy-mini" data-copy-tool="${esc(tool)}">Copy tool</button><span class="badge ${esc(sr.status||'success')}">${esc(sr.status||'success')}</span></div>
          </div>
          ${sr.error ? `<div class="empty" style="color:#fca5a5;">${esc(sr.error)}</div>` : ''}
          ${sf.length ? sf.map(f=>`
            <div class="finding" id="finding-${esc(f.__fid)}">
              <div class="finding-top"><div class="title"><span class="sev-tag ${esc(f.severity||'UNKNOWN')}">${esc(f.severity||'UNKNOWN')}</span>${esc(f.title || f.rule_id || 'Finding')}</div><button class="copy-mini" data-copy-fid="${esc(f.__fid)}">Copy</button></div>
              <div class="meta">
                ${f.file_path ? `<div><strong>File:</strong> <code>${esc(f.file_path)}${f.line?':'+f.line:''}</code></div>` : ''}
                ${f.rule_id ? `<div><strong>Rule:</strong> <code>${esc(f.rule_id)}</code></div>` : ''}
                ${f.cwe ? `<div><strong>CWE:</strong> ${esc(f.cwe)}</div>` : ''}
                ${f.confidence ? `<div><strong>Confidence:</strong> ${esc(f.confidence)}</div>` : ''}
                <div><strong>Status:</strong> New</div>
                ${f.owasp_top10 ? `<div><strong>OWASP Top 10:2025:</strong> ${esc(f.owasp_top10)}</div>` : ''}
                ${(f.mitre_attack && f.mitre_attack.length) ? `<div><strong>MITRE ATT&CK:</strong> ${esc(f.mitre_attack.join(', '))}</div>` : ''}
                ${f.asvs ? `<div><strong>ASVS:</strong> ${esc(f.asvs)}</div>` : ''}
                ${f.wstg ? `<div><strong>WSTG:</strong> ${esc(f.wstg)}</div>` : ''}
                ${f.masvs ? `<div><strong>MASVS:</strong> ${esc(f.masvs)}</div>` : ''}
                ${f.message ? `<div><strong>Details:</strong> ${esc(f.message)}</div>` : ''}
                ${f.recommendation ? `<div><strong>Recommendation:</strong> ${esc(f.recommendation)}</div>` : ''}
                ${f.code_snippet ? `<div class="poc-block" style="margin-top:10px;border:1px solid #2f2f2f;border-radius:10px;overflow:hidden;background:#0f0f0f;">
                  <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;padding:8px 12px;background:#171717;border-bottom:1px solid #2a2a2a;flex-wrap:wrap;">
                    <div style="font-size:12px;font-weight:700;color:#f3f3f3;">Vulnerable Code Evidence (PoC)</div>
                    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                      <button class="copy-mini" data-copy-path="${esc(f.__fid)}">Copy path</button>
                      <button class="copy-mini" data-copy-poc="${esc(f.__fid)}">Copy PoC</button>
                    </div>
                  </div>
                  <div style="padding:10px 12px;font-size:11px;color:#d4d4d4;border-bottom:1px solid #1f1f1f;line-height:1.8;background:#141414;">
                    <div><strong style="color:#f3f3f3;">Path:</strong> <code>${esc(f.file_path || 'N/A')}</code></div>
                    <div><strong style="color:#f3f3f3;">Line:</strong> <code>${esc(f.line ? String(f.line) : 'N/A')}${f.end_line ? ' - ' + esc(String(f.end_line)) : ''}</code></div>
                    <div class="muted">The highlighted line (<code>&gt;</code>) shows the vulnerable location. Verify the path/line in the source before fixing.</div>
                  </div>
                  <pre style="margin:0;padding:12px;color:#d4d4d4;overflow:auto;white-space:pre-wrap;word-break:break-word;font-size:11px;line-height:1.6;max-height:320px;"><code>${esc(f.code_snippet)}</code></pre>
                </div>` : `<div class="muted" style="margin-top:8px;padding:10px;border:1px dashed #2a2a2a;border-radius:8px;">
                  <div><strong style="color:#e5e5e5;">PoC location:</strong> <code>${esc(f.file_path || 'N/A')}</code>${f.line ? ` (line <code>${esc(String(f.line))}</code>)` : ''}</div>
                  <div style="margin-top:4px;">No code snippet captured for this finding (common for dependency/IaC/binary findings). Re-scan a local source folder to capture PoC evidence.</div>
                </div>`}
              </div>
            </div>`).join('') : `<div class="empty">${sr.status==='skipped' ? (sr.error||'Scanner skipped.') : sr.status==='failed' ? (sr.error||'Scan failed.') : ((window.__lastReport && (window.__lastReport.total_findings||0)===0) ? 'Scan completed. No vulnerabilities found.' : 'No findings reported for current filter.')}</div>`}
        </div>`;
      }).join('') || '<div class="empty">Scan completed. No vulnerabilities found.</div>';

      // highlight PoC marker lines
      resultsEl.querySelectorAll('.poc-block pre code').forEach(codeEl=>{
        const raw = codeEl.textContent || '';
        const lines = raw.split('\n');
        if(lines.some(l=>l.startsWith('> '))){
          codeEl.innerHTML = lines.map(l=>{
            if(l.startsWith('> ')) return '<span style="display:block;background:rgba(239,68,68,.18);color:#fecaca;">'+esc(l)+'</span>';
            return '<span style="display:block;color:#bdbdbd;">'+esc(l)+'</span>';
          }).join('');
        }
      });
      resultsEl.querySelectorAll('[data-copy-path]').forEach(btn=>{ btn.addEventListener('click', ()=>{ const fid=Number(btn.getAttribute('data-copy-path')); const f=(window.__flatFindings||[]).find(x=>Number(x.__fid)===fid); if(!f){ copyText('Path not available.', btn); return; } const p=(f.file_path||'') + (f.line?':'+f.line:''); copyText(p || 'Path not available.', btn); }); });
      resultsEl.querySelectorAll('[data-copy-poc]').forEach(btn=>{ btn.addEventListener('click', ()=>{ const fid=Number(btn.getAttribute('data-copy-poc')); const f=(window.__flatFindings||[]).find(x=>Number(x.__fid)===fid); if(!f || !f.code_snippet){ copyText('No PoC snippet available.', btn); return; } const loc=(f.file_path||'N/A') + (f.line?':'+f.line:''); const poc=`Path: ${loc}\nRule: ${f.rule_id||f.title||''}\nSeverity: ${f.severity||'UNKNOWN'}\n\n${String(f.code_snippet)}`; copyText(poc, btn); }); });
      resultsEl.querySelectorAll('[data-copy-tool]').forEach(btn=>{ btn.addEventListener('click', ()=>{ const tool=btn.getAttribute('data-copy-tool'); const items=(window.__flatFindings||[]).filter(f=>f.tool===tool); if(!items.length){ copyText('No findings for '+tool, btn); return; } copyText(items.map((f,i)=>findingToText(f,i)).join('\n\n---\n\n'), btn); }); });
      resultsEl.querySelectorAll('[data-copy-fid]').forEach(btn=>{ btn.addEventListener('click', ()=>{ const fid=Number(btn.getAttribute('data-copy-fid')); const f=(window.__flatFindings||[]).find(x=>Number(x.__fid)===fid); if(f) copyText(findingToText(f), btn); }); });
    }

    if($('detailSort')) $('detailSort').addEventListener('change', renderDetails);
    if($('detailToolFilter')) $('detailToolFilter').addEventListener('change', renderDetails);
    if($('detailSevFilter')) $('detailSevFilter').addEventListener('change', renderDetails);

    async function loadHistory(){
      if(!historyList) return;
      try{
        const res=await fetch('/history'); const data=await res.json(); const items=(data&&data.items)||[];
        if(!items.length){ historyList.innerHTML='<div class="empty">No scan history yet.</div>'; return; }
        historyList.innerHTML = items.map(it=>{
          const sev=it.severity_summary||{};
          const badges=['CRITICAL','HIGH','MEDIUM','LOW'].map(k=>`<span class="sev-tag ${k}" style="margin-right:4px;">${k}: ${sev[k]||0}</span>`).join('');
          return `<div class="history-item">
            <div>
              <div class="history-title">${esc(it.target||'scan')}</div>
              <div class="history-meta">${esc(it.created_at||'')} | Total: ${esc(it.total_findings||0)} | Tools: ${esc(it.tools_ran||0)}/${esc(it.tools_total||0)}</div>
              <div style="margin-top:8px;">${badges}</div>
            </div>
            <div class="history-actions">
              <a class="small-btn" href="/history/${encodeURIComponent(it.id)}/html" target="_blank">Open HTML report</a>
              <a class="small-btn" href="/history/${encodeURIComponent(it.id)}/download/html">Download HTML</a>
              <a class="small-btn" href="/history/${encodeURIComponent(it.id)}/download/pdf" target="_blank">View PDF</a>
              <a class="small-btn" href="/history/${encodeURIComponent(it.id)}/download/json">Download JSON</a>
              <button class="small-btn" data-load-history="${esc(it.id)}">Load into dashboard</button>
              <button class="small-btn" data-del-history="${esc(it.id)}" style="color:#fca5a5;border-color:rgba(239,68,68,.25);">Delete</button>
            </div>
          </div>`;
        }).join('');
        historyList.querySelectorAll('[data-load-history]').forEach(btn=>{
          btn.addEventListener('click', async ()=>{
            try{ const r=await fetch('/history/'+encodeURIComponent(btn.dataset.loadHistory)); const report=await r.json(); lastReport=report; window.__lastReport=report; renderReport(report); setStatus('Loaded scan from history: '+(report.target_label||report.target||'scan')); showView('home'); }catch(e){ setError('Could not load history item.'); }
          });
        });
        historyList.querySelectorAll('[data-del-history]').forEach(btn=>{
          btn.addEventListener('click', async ()=>{
            const id = btn.dataset.delHistory;
            if(!id) return;
            if(!confirm('Delete this scan history item?')) return;
            try{ await fetch('/history/'+encodeURIComponent(id)+'/delete', {method:'POST'}); loadHistory(); }catch(e){ setError('Could not delete history item.'); }
          });
        });
      }catch(e){ historyList.innerHTML='<div class="empty">Could not load history.</div>'; }
    }
    if($('refreshHistoryBtn')) $('refreshHistoryBtn').addEventListener('click', loadHistory);
    if($('clearHistoryBtn')) $('clearHistoryBtn').addEventListener('click', async ()=>{ if(!confirm('Clear all scan history?')) return; try{ await fetch('/history/clear',{method:'POST'}); loadHistory(); }catch(e){ setError('Could not clear history.'); } });

    // zoom
    document.querySelectorAll('[data-zoom]').forEach(btn=>btn.addEventListener('click', ()=>openZoom(btn.getAttribute('data-zoom'), btn.getAttribute('data-title')||'Chart')));
    if($('zoomClose')) $('zoomClose').addEventListener('click', closeZoom);
    const zoomModal=$('zoomModal'); if(zoomModal) zoomModal.addEventListener('click', (e)=>{ if(e.target===zoomModal) closeZoom(); });
    document.addEventListener('keydown', (e)=>{ if(e.key==='Escape') closeZoom(); });

    showView('home');
    loadHistory();
  }

  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
</script>
</body>
</html>"""

if __name__ == '__main__':
    print("SentinelScan web UI running at http://127.0.0.1:5000")
    app.run(host='127.0.0.1', port=5000, debug=True, use_reloader=True)


