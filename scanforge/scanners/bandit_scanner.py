from __future__ import annotations
import json
from pathlib import Path
from scanforge.models import Finding, normalize_severity
from scanforge.scanners.base import Scanner


class BanditScanner(Scanner):
    name = "bandit"
    category = "sast"
    binary = "bandit"

    def is_installed(self) -> bool:
        # bandit may be installed as python -m bandit
        import shutil, subprocess, sys
        if shutil.which("bandit"):
            return True
        try:
            r = subprocess.run([sys.executable, "-m", "bandit", "--version"], capture_output=True, text=True, timeout=10)
            return r.returncode == 0
        except Exception:
            return False

    def build_command(self, target: Path) -> list[str]:
        import shutil, sys
        exe = "bandit" if shutil.which("bandit") else sys.executable
        if exe == sys.executable:
            return [exe, "-m", "bandit", "-r", "-f", "json", "-q", str(target)]
        return [exe, "-r", "-f", "json", "-q", str(target)]

    def parse(self, stdout: str, stderr: str, target: Path) -> list[Finding]:
        text = stdout.strip()
        if not text:
            return []
        # bandit may print non-json prelude; find first {
        i = text.find('{')
        if i == -1:
            return []
        data = json.loads(text[i:])
        findings: list[Finding] = []
        for r in (data.get("results") or []):
            findings.append(Finding(
                tool=self.name,
                rule_id=r.get("test_id") or r.get("test_name") or "BANDIT",
                title=r.get("issue_text") or r.get("test_name") or "Bandit finding",
                severity=normalize_severity(r.get("issue_severity", "MEDIUM")),
                message=(r.get("issue_text") or "")[:1000],
                file_path=r.get("filename") or "",
                line=r.get("line_number"),
                end_line=(r.get("line_range") or [None])[-1],
                cwe=str((r.get("issue_cwe") or {}).get("id") or ""),
                confidence=str(r.get("issue_confidence") or ""),
                category="sast",
                metadata={"test_name": r.get("test_name"), "more_info": r.get("more_info")},
            ))
        return findings
