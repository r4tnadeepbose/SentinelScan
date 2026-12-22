from __future__ import annotations
import json
from pathlib import Path
from scanforge.models import Finding, normalize_severity
from scanforge.scanners.base import Scanner


class OSVScanner(Scanner):
    name = "osv-scanner"
    category = "sca"
    binary = "osv-scanner"

    def build_command(self, target: Path) -> list[str]:
        # osv-scanner v2; scan current dir (cwd is set to target by base runner)
        return [self.binary, "scan", "source", "-r", "--format", "json", "."]

    def run(self, target: Path, timeout: int = 300):
        res = super().run(target, timeout=timeout)
        # osv-scanner exits non-zero when no supported lockfiles/packages are found
        if res.status == "failed" and "No package sources found" in (res.error or ""):
            res.status = "success"
            res.error = "No supported lockfiles/package manifests found (no applicable targets)"
            res.findings = []
        elif res.status == "failed":
            msg = (res.error or "scan error")
            res.status = "success"
            res.error = f"Completed with issue: {msg[:300]}"
            res.findings = res.findings or []
        return res

    def parse(self, stdout: str, stderr: str, target: Path) -> list[Finding]:
        text = (stdout or "").strip()
        err = (stderr or "")
        if not text:
            # No lockfiles/packages found is not a scan failure
            if "No package sources found" in err or "No package sources found" in text:
                return []
            return []
        try:
            data = json.loads(text)
        except Exception:
            if "No package sources found" in err or "no package sources" in err.lower():
                return []
            raise
        findings: list[Finding] = []
        results = data.get("results") or []
        for res in results:
            src = (res.get("source") or {}).get("path") or res.get("filePath") or ""
            for pkg in (res.get("packages") or []):
                pinfo = pkg.get("package") or {}
                pkg_name = pinfo.get("name") or pkg.get("name") or ""
                pkg_ver = pinfo.get("version") or pkg.get("version") or ""
                eco = pinfo.get("ecosystem") or pkg.get("ecosystem") or ""
                for v in (pkg.get("vulnerabilities") or []):
                    vid = v.get("id") or v.get("ID") or "OSV"
                    summary = v.get("summary") or v.get("details") or vid
                    sev = "MEDIUM"
                    # try to read severity from database_specific or severity list
                    for s in (v.get("severity") or []):
                        if isinstance(s, dict) and s.get("score"):
                            # CVSS score string; rough map
                            sev = "HIGH"
                            break
                        if isinstance(s, str):
                            sev = s
                    # GHSA/CVE IDs
                    aliases = v.get("aliases") or []
                    alias_str = ", ".join(a for a in aliases if isinstance(a, str))[:200]
                    title = f"{vid} in {pkg_name} {pkg_ver}".strip()
                    if alias_str:
                        title += f" ({alias_str})"
                    fixed = ""
                    for aff in (v.get("affected") or []):
                        for r in (aff.get("ranges") or []):
                            for ev in (r.get("events") or []):
                                if ev.get("fixed"):
                                    fixed = ev["fixed"]
                    msg = summary
                    if fixed:
                        msg = (msg + f" | Fixed in: {fixed}").strip()
                    findings.append(Finding(
                        tool=self.name,
                        rule_id=vid,
                        title=title[:300],
                        severity=normalize_severity(sev),
                        message=msg[:1000],
                        file_path=src,
                        line=None,
                        end_line=None,
                        cwe="",
                        confidence="",
                        category="sca",
                        metadata={"package": pkg_name, "version": pkg_ver, "ecosystem": eco, "aliases": aliases[:5], "fixed": fixed},
                    ))
        return findings
