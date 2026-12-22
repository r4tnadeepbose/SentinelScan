from __future__ import annotations
import json
from pathlib import Path
from scanforge.models import Finding, normalize_severity
from scanforge.scanners.base import ScanResult, Scanner


class TerrascanScanner(Scanner):
    name = "terrascan"
    category = "iac"
    binary = "terrascan"

    def build_command(self, target: Path) -> list[str]:
        # -d target dir, -o json. terrascan auto-detects iac type in many cases; if not, users can run specific scans.
        return [self.binary, "scan", "-d", str(target), "-o", "json"]

    def _no_applicable_targets(self, text: str) -> bool:
        t = (text or "").strip()
        if not t:
            return False
        # JSON path
        try:
            data = json.loads(t)
            if isinstance(data, dict):
                results = data.get("results", {}) or {}
                violations = results.get("violations") or []
                scan_errors = results.get("scan_errors") or []
                if not violations and scan_errors:
                    markers = ("not found", "no terraform config files", "has no terraform", "no kubernetes", "no dockerfile", "no helm", "no cft", "no kustomize")
                    msgs = [str((e or {}).get("errMsg", "")).lower() for e in scan_errors]
                    if msgs and all(any(m in msg for m in markers) for msg in msgs):
                        return True
        except Exception:
            pass
        # Fallback for truncated/error-text cases
        low = t.lower()
        if "scan_errors" in low and "violations" not in low:
            markers = ("not found", "no terraform config files", "has no terraform")
            if any(m in low for m in markers):
                return True
        return False

    def run(self, target: Path, timeout: int = 300) -> ScanResult:
        res = super().run(target, timeout)
        if res.status == "failed" and self._no_applicable_targets(res.error or ""):
            return ScanResult(tool=self.name, status="success", findings=[], error="No IaC files found for supported terrascan types (no applicable targets)", command=res.command, raw_count=0)
        return res

    def parse(self, stdout: str, stderr: str, target: Path) -> list[Finding]:
        text = stdout.strip()
        if not text:
            # terrascan sometimes prints to stderr
            text = stderr.strip()
        if not text:
            return []
        data = json.loads(text)
        results = (data.get("results", {}) or {}) if isinstance(data, dict) else {}
        violations = results.get("violations", []) or []
        findings = []
        for item in violations:
            findings.append(Finding(
                tool=self.name,
                rule_id=item.get("rule_id", "") or item.get("rule_name", ""),
                title=item.get("description", item.get("rule_name", "IaC violation")),
                severity=normalize_severity(item.get("severity") or "MEDIUM"),
                message=item.get("description", ""),
                file_path=item.get("file", ""),
                line=item.get("line"),
                cwe="",
                confidence="HIGH",
                category=self.category,
                metadata={"category": item.get("category"), "resource_type": item.get("resource_type"), "resource_name": item.get("resource_name")},
            ))
        return findings
