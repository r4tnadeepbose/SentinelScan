from __future__ import annotations
import json
from pathlib import Path
from scanforge.models import Finding, normalize_severity
from scanforge.scanners.base import Scanner


class PipAuditScanner(Scanner):
    name = "pip-audit"
    category = "sca"
    binary = "pip-audit"

    def is_installed(self) -> bool:
        import shutil, subprocess, sys
        if shutil.which("pip-audit"):
            return True
        try:
            r = subprocess.run([sys.executable, "-m", "pip_audit", "--version"], capture_output=True, text=True, timeout=10)
            return r.returncode == 0
        except Exception:
            return False

    def run(self, target: Path, timeout: int = 300):
        from scanforge.scanners.base import ScanResult
        reqs = list(target.rglob("requirements*.txt")) + list(target.rglob("Pipfile.lock")) + list(target.rglob("poetry.lock")) + list(target.rglob("pyproject.toml"))
        if not reqs:
            return ScanResult(tool=self.name, status="success", error="No Python dependency manifests found (no applicable targets)", findings=[])
        return super().run(target, timeout=timeout)

    def build_command(self, target: Path) -> list[str]:
        import shutil, sys
        exe = "pip-audit" if shutil.which("pip-audit") else sys.executable
        prefix = [exe] if exe != sys.executable else [exe, "-m", "pip_audit"]
        # prefer requirements file if present
        reqs = list(target.glob("requirements*.txt"))
        if reqs:
            return prefix + ["-r", str(reqs[0]), "-f", "json", "--progress-spinner", "off"]
        return prefix + ["-f", "json", "--progress-spinner", "off"]

    def parse(self, stdout: str, stderr: str, target: Path) -> list[Finding]:
        text = stdout.strip()
        if not text:
            return []
        i = text.find('{')
        j = text.find('[')
        start = min([x for x in [i, j] if x != -1], default=-1)
        if start == -1:
            return []
        data = json.loads(text[start:])
        findings: list[Finding] = []
        deps = data.get("dependencies") if isinstance(data, dict) else data
        for dep in (deps or []):
            name = dep.get("name") or ""
            ver = dep.get("version") or ""
            for v in (dep.get("vulns") or []):
                vid = v.get("id") or "PYVULN"
                fix = ", ".join(v.get("fix_versions") or [])
                msg = v.get("description") or ""
                if fix:
                    msg = (msg + f" | Fix: {fix}").strip(" |")
                findings.append(Finding(
                    tool=self.name,
                    rule_id=vid,
                    title=f"{vid} in {name} {ver}".strip(),
                    severity=normalize_severity("HIGH" if fix else "MEDIUM"),
                    message=msg[:1000],
                    file_path=name,
                    line=None,
                    end_line=None,
                    cwe="",
                    confidence="",
                    category="sca",
                    metadata={"package": name, "version": ver, "fix_versions": v.get("fix_versions"), "aliases": v.get("aliases")},
                ))
        return findings
