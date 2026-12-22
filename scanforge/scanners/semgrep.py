from __future__ import annotations
import json
import os
from pathlib import Path
from scanforge.models import Finding, normalize_severity
from scanforge.scanners.base import Scanner


class SemgrepScanner(Scanner):
    name = "semgrep"
    category = "sast"
    binary = "semgrep"

    def build_command(self, target: Path) -> list[str]:
        cpu = os.cpu_count() or 4
        # --config auto requires metrics; keep metrics on (default) for auto config.
        return [self.binary, "scan", "--json", "--config", "auto", "--quiet", "--jobs", str(max(2, cpu)), str(target)]

    def parse(self, stdout: str, stderr: str, target: Path) -> list[Finding]:
        text = stdout.strip()
        if not text:
            return []
        data = json.loads(text)
        results = data.get("results", []) if isinstance(data, dict) else []
        findings = []
        for item in results:
            extra = item.get("extra", {}) or {}
            meta = extra.get("metadata", {}) or {}
            cwe = meta.get("cwe")
            if isinstance(cwe, list):
                cwe = ", ".join(str(x) for x in cwe)
            findings.append(Finding(
                tool=self.name,
                rule_id=item.get("check_id", ""),
                title=extra.get("message", item.get("check_id", "Semgrep finding")),
                severity=normalize_severity(extra.get("severity", "MEDIUM")),
                message=extra.get("message", ""),
                file_path=item.get("path", ""),
                line=(item.get("start", {}) or {}).get("line"),
                end_line=(item.get("end", {}) or {}).get("line"),
                cwe=str(cwe or ""),
                confidence=str(meta.get("confidence", "")),
                category=self.category,
                metadata={"likelihood": meta.get("likelihood"), "impact": meta.get("impact"), "owasp": meta.get("owasp")},
            ))
        return findings


class OpenGrepScanner(SemgrepScanner):
    name = "opengrep"
    category = "sast"
    binary = "opengrep"

    def build_command(self, target: Path) -> list[str]:
        # OpenGrep aims to be semgrep-compatible
        cpu = os.cpu_count() or 4
        return [self.binary, "scan", "--json", "--config", "auto", "--quiet", "--jobs", str(max(2, cpu)), str(target)]
