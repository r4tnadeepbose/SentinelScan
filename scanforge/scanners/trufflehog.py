from __future__ import annotations
import json
from pathlib import Path
from scanforge.models import Finding, normalize_severity
from scanforge.scanners.base import Scanner


class TruffleHogScanner(Scanner):
    name = "trufflehog"
    category = "secrets"
    binary = "trufflehog"

    def build_command(self, target: Path) -> list[str]:
        return [self.binary, "filesystem", str(target), "--json", "--no-update"]

    def parse(self, stdout: str, stderr: str, target: Path) -> list[Finding]:
        findings = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(item, dict):
                continue
            source_meta = item.get("SourceMetadata", {}) or {}
            fs = (source_meta.get("Data", {}) or {}).get("Filesystem", {}) or {}
            file_path = fs.get("file", "") or item.get("SourceName", "")
            line_no = fs.get("line")
            verified = item.get("Verified", False)
            detector = item.get("DetectorName", "secret")
            raw = item.get("Raw", "") or item.get("RawV2", "")
            findings.append(Finding(
                tool=self.name,
                rule_id=detector,
                title=f"Secret detected: {detector}",
                severity="CRITICAL" if verified else "HIGH",
                message=f"{'Verified' if verified else 'Potential'} secret ({detector}) detected",
                file_path=str(file_path),
                line=int(line_no) if line_no is not None else None,
                confidence="HIGH" if verified else "MEDIUM",
                category=self.category,
                metadata={"verified": verified, "detector_type": item.get("DetectorType"), "redacted": raw[:6] + "..." if raw else ""},
            ))
        return findings
