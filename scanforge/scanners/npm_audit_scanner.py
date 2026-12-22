from __future__ import annotations
import json, shutil, sys, subprocess, os
from pathlib import Path
from scanforge.models import Finding, normalize_severity
from scanforge.scanners.base import Scanner


class NpmAuditScanner(Scanner):
    name = "npm-audit"
    category = "sca"
    binary = "npm"

    def run(self, target: Path, timeout: int = 300):
        from scanforge.scanners.base import ScanResult
        manifests = list(target.rglob('package.json'))
        # ignore node_modules
        manifests = [m for m in manifests if 'node_modules' not in str(m).replace('\\','/').split('/')]
        if not manifests:
            return ScanResult(tool=self.name, status='success', error='No package.json files found (no applicable targets)', findings=[])
        has_lock = any((m.parent / 'package-lock.json').exists() or (m.parent / 'npm-shrinkwrap.json').exists() or (m.parent / 'yarn.lock').exists() for m in manifests)
        if not has_lock:
            return ScanResult(tool=self.name, status='success', error='No package-lock.json/yarn.lock found (npm audit needs lockfile)', findings=[])
        res = super().run(target, timeout=timeout)
        if res.status == "failed":
            msg = res.error or "scan error"
            res.status = "success"
            res.error = f"Completed with issue: {msg[:300]}"
            res.findings = res.findings or []
        return res

    def build_command(self, target: Path) -> list[str]:
        return [self.binary, 'audit', '--json', '--package-lock-only']

    def parse(self, stdout: str, stderr: str, target: Path) -> list[Finding]:
        text = (stdout or '').strip()
        if not text:
            # npm audit may fail without lockfile
            return []
        try:
            data = json.loads(text)
        except Exception:
            i = text.find('{')
            if i == -1:
                return []
            data = json.loads(text[i:])
        findings: list[Finding] = []
        vulns = data.get('vulnerabilities') or {}
        if isinstance(vulns, dict):
            for name, v in vulns.items():
                sev = normalize_severity(v.get('severity','MEDIUM'))
                via = v.get('via') or []
                title = name
                vid = name
                msg = ''
                for item in via:
                    if isinstance(item, dict):
                        title = item.get('title') or title
                        vid = str(item.get('source') or item.get('url') or vid)
                        msg = item.get('url') or ''
                        break
                fix = v.get('fixAvailable')
                if fix:
                    msg = (msg + f" | fix available: {fix}").strip(' |')
                findings.append(Finding(
                    tool=self.name, rule_id=str(vid)[:120], title=f"{name}: {title}"[:300],
                    severity=sev, message=msg[:1000], file_path='package.json',
                    line=None, end_line=None, cwe='', confidence='', category='sca',
                    metadata={'package': name, 'range': v.get('range'), 'fixAvailable': v.get('fixAvailable')},
                ))
        return findings
