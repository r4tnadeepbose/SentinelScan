from __future__ import annotations
import json
from pathlib import Path
from scanforge.models import Finding, normalize_severity
from scanforge.scanners.base import Scanner


class CheckovScanner(Scanner):
    name = "checkov"
    category = "iac"
    binary = "checkov"

    def build_command(self, target: Path) -> list[str]:
        return [self.binary, "-d", str(target), "-o", "json", "--quiet"]

    def parse(self, stdout: str, stderr: str, target: Path) -> list[Finding]:
        text = stdout.strip()
        if not text:
            return []
        data = json.loads(text)
        # checkov can return dict or list of dicts (multiple frameworks)
        reports = data if isinstance(data, list) else [data]
        findings = []
        for report in reports:
            if not isinstance(report, dict):
                continue
            results = (report.get("results", {}) or {})
            failed = results.get("failed_checks", []) or []
            for item in failed:
                findings.append(Finding(
                    tool=self.name,
                    rule_id=item.get("check_id", ""),
                    title=item.get("check_name", "IaC misconfiguration"),
                    severity=normalize_severity(item.get("severity") or "MEDIUM"),
                    message=item.get("check_name", ""),
                    file_path=item.get("file_path", ""),
                    line=item.get("file_line_range", [None])[0] if item.get("file_line_range") else None,
                    end_line=item.get("file_line_range", [None, None])[1] if item.get("file_line_range") and len(item.get("file_line_range")) > 1 else None,
                    cwe="",
                    confidence="HIGH",
                    category=self.category,
                    metadata={"resource": item.get("resource"), "guideline": item.get("guideline"), "framework": report.get("check_type")},
                ))
        return findings
