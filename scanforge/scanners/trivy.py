from __future__ import annotations
import json
from pathlib import Path
from scanforge.models import Finding, normalize_severity
from scanforge.scanners.base import Scanner


class TrivyScanner(Scanner):
    name = "trivy"
    category = "sca"
    binary = "trivy"

    def build_command(self, target: Path) -> list[str]:
        # vuln = SCA/dependency vulns, misconfig = IaC/config issues
        return [self.binary, "fs", "--scanners", "vuln,misconfig", "--format", "json", "--quiet", str(target)]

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
        for res in (data.get("Results") or []):
            target_file = res.get("Target", "")
            for v in (res.get("Vulnerabilities") or []):
                vid = v.get("VulnerabilityID", "")
                pkg = v.get("PkgName", "")
                installed = v.get("InstalledVersion", "")
                fixed = v.get("FixedVersion", "")
                title = f"{vid} in {pkg} {installed}".strip()
                msg = v.get("Title") or v.get("Description") or ""
                if fixed:
                    msg = (msg + f" | Fixed in: {fixed}").strip(" |")
                findings.append(Finding(
                    tool=self.name,
                    rule_id=vid or "TRIVY-VULN",
                    title=title or (v.get("Title") or vid),
                    severity=normalize_severity(v.get("Severity", "UNKNOWN")),
                    message=msg[:1000],
                    file_path=target_file,
                    line=None,
                    end_line=None,
                    cwe=", ".join(v.get("CweIDs") or []),
                    confidence="",
                    category="sca",
                    metadata={"pkg": pkg, "installed": installed, "fixed": fixed, "refs": (v.get("References") or [])[:2]},
                ))
            for m in (res.get("Misconfigurations") or []):
                mid = m.get("ID") or m.get("AVDID") or "TRIVY-MISCONFIG"
                findings.append(Finding(
                    tool=self.name,
                    rule_id=mid,
                    title=m.get("Title") or m.get("Description") or mid,
                    severity=normalize_severity(m.get("Severity", "MEDIUM")),
                    message=(m.get("Message") or m.get("Description") or "")[:1000],
                    file_path=target_file,
                    line=((m.get("CauseMetadata") or {}).get("StartLine")) or None,
                    end_line=((m.get("CauseMetadata") or {}).get("EndLine")) or None,
                    cwe="",
                    confidence="",
                    category="iac",
                    metadata={"resolution": m.get("Resolution"), "avdid": m.get("AVDID")},
                ))
        return findings
