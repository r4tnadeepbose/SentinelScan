from __future__ import annotations
import json
from pathlib import Path
from scanforge.models import Finding, normalize_severity
from scanforge.scanners.base import Scanner


class GitleaksScanner(Scanner):
    name = "gitleaks"
    category = "secrets"
    binary = "gitleaks"

    def build_command(self, target: Path) -> list[str]:
        # --exit-code 0 so we handle findings ourselves; --no-git for plain fs scan
        return [self.binary, "detect", "--source", str(target), "--report-format", "json", "--report-path", "-", "--no-git", "--exit-code", "0"]

    def parse(self, stdout: str, stderr: str, target: Path) -> list[Finding]:
        text = stdout.strip()
        if not text:
            return []
        data = json.loads(text)
        if not isinstance(data, list):
            return []
        findings = []
        for item in data:
            findings.append(Finding(
                tool=self.name,
                rule_id=item.get("RuleID", "") or item.get("RuleID", ""),
                title=item.get("Description", "Secret detected"),
                severity=normalize_severity(item.get("Severity", "HIGH")),
                message=item.get("Match", "") or item.get("Description", "Potential secret detected"),
                file_path=item.get("File", ""),
                line=item.get("StartLine"),
                end_line=item.get("EndLine"),
                confidence="HIGH",
                category=self.category,
                metadata={"commit": item.get("Commit", ""), "author": item.get("Author", "")},
            ))
        return findings
