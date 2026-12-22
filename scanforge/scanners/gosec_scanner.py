from __future__ import annotations
import json
from pathlib import Path
from scanforge.models import Finding, normalize_severity
from scanforge.scanners.base import Scanner


class GosecScanner(Scanner):
    name = "gosec"
    category = "sast"
    binary = "gosec"

    def run(self, target: Path, timeout: int = 300):
        # If no Go files, report success with 0 findings (tool still ran/applicable check)
        from scanforge.scanners.base import ScanResult
        has_go = any(target.rglob("*.go"))
        if not has_go:
            return ScanResult(tool=self.name, status="success", error="No Go files found (no applicable targets)", findings=[])
        return super().run(target, timeout=timeout)

    def build_command(self, target: Path) -> list[str]:
        return [self.binary, "-fmt=json", "-quiet", "./..."]

    def parse(self, stdout: str, stderr: str, target: Path) -> list[Finding]:
        text = stdout.strip()
        if not text:
            return []
        data = json.loads(text)
        findings: list[Finding] = []
        for i in (data.get("Issues") or []):
            cwe = i.get("cwe") or {}
            cwe_id = f"CWE-{cwe.get('id')}" if cwe.get('id') else ""
            line = i.get("line")
            try:
                line = int(str(line).split("-")[0])
            except Exception:
                line = None
            findings.append(Finding(
                tool=self.name,
                rule_id=i.get("rule_id") or "GOSEC",
                title=i.get("details") or i.get("rule_id") or "Gosec finding",
                severity=normalize_severity(i.get("severity", "MEDIUM")),
                message=(i.get("details") or "")[:1000],
                file_path=i.get("file") or "",
                line=line,
                end_line=None,
                cwe=cwe_id,
                confidence=str(i.get("confidence") or ""),
                category="sast",
                metadata={"nosec": i.get("nosec")},
            ))
        return findings
