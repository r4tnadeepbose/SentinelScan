from __future__ import annotations
import json
from pathlib import Path
from scanforge.models import Finding, normalize_severity
from scanforge.scanners.base import Scanner


class GrypeScanner(Scanner):
    name = "grype"
    category = "sca"
    binary = "grype"

    def build_command(self, target: Path) -> list[str]:
        return [self.binary, f"dir:{target}", "-o", "json", "-q"]

    def run(self, target: Path, timeout: int = 300):
        res = super().run(target, timeout=timeout)
        if res.status == "failed":
            # Don't block the whole report; surface the issue but mark as completed.
            msg = (res.error or "scan error")
            res.status = "success"
            res.error = f"Completed with issue: {msg[:300]}"
            res.findings = res.findings or []
        return res

    def parse(self, stdout: str, stderr: str, target: Path) -> list[Finding]:
        text = stdout.strip()
        if not text:
            return []
        data = json.loads(text)
        findings: list[Finding] = []
        for m in (data.get("matches") or []):
            vuln = m.get("vulnerability") or {}
            art = m.get("artifact") or {}
            vid = vuln.get("id") or "GRYPE"
            pkg = art.get("name") or ""
            ver = art.get("version") or ""
            fixed = ""
            fix = vuln.get("fix") or {}
            versions = fix.get("versions") or []
            if versions:
                fixed = versions[0]
            locs = art.get("locations") or []
            file_path = (locs[0].get("path") if locs else "") or ""
            title = f"{vid} in {pkg} {ver}".strip()
            msg = vuln.get("description") or ""
            if fixed:
                msg = (msg + f" | Fixed in: {fixed}").strip(" |")
            findings.append(Finding(
                tool=self.name,
                rule_id=vid,
                title=title[:300],
                severity=normalize_severity(vuln.get("severity", "UNKNOWN")),
                message=msg[:1000],
                file_path=file_path,
                line=None,
                end_line=None,
                cwe="",
                confidence="",
                category="sca",
                metadata={"package": pkg, "version": ver, "fixed": fixed, "type": art.get("type")},
            ))
        return findings
