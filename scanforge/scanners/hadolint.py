from __future__ import annotations
import json
from pathlib import Path
from scanforge.models import Finding, normalize_severity
from scanforge.scanners.base import Scanner


_LEVEL = {"error": "HIGH", "warning": "MEDIUM", "info": "LOW", "style": "INFO", "ignore": "INFO"}


class HadolintScanner(Scanner):
    name = "hadolint"
    category = "sast"
    binary = "hadolint"

    def build_command(self, target: Path) -> list[str]:
        # hadolint takes file args; we'll scan common Dockerfile names
        dockerfiles = []
        for name in ("Dockerfile", "dockerfile", "Containerfile"):
            p = target / name
            if p.exists():
                dockerfiles.append(str(p))
        # also glob
        for p in target.rglob("Dockerfile*"):
            s = str(p)
            if s not in dockerfiles and p.is_file():
                dockerfiles.append(s)
        for p in target.rglob("*.dockerfile"):
            s = str(p)
            if s not in dockerfiles and p.is_file():
                dockerfiles.append(s)
        if not dockerfiles:
            # still run against Dockerfile to get a clean exit/parse
            dockerfiles = [str(target / "Dockerfile")]
        return [self.binary, "--format", "json"] + dockerfiles[:50]

    def run(self, target: Path, timeout: int = 300) -> "ScanResult":
        # custom run: skip if no dockerfiles
        from scanforge.scanners.base import ScanResult
        dockerfiles = []
        for name in ("Dockerfile", "dockerfile", "Containerfile"):
            p = target / name
            if p.exists():
                dockerfiles.append(str(p))
        for p in list(target.rglob("Dockerfile*")) + list(target.rglob("*.dockerfile")):
            s = str(p)
            if s not in dockerfiles and p.is_file():
                dockerfiles.append(s)
        if not dockerfiles:
            return ScanResult(tool=self.name, status="success", error="No Dockerfiles found (no applicable targets)", findings=[])
        return super().run(target, timeout=timeout)

    def parse(self, stdout: str, stderr: str, target: Path) -> list[Finding]:
        text = stdout.strip()
        if not text:
            return []
        data = json.loads(text)
        if isinstance(data, dict):
            data = [data]
        findings: list[Finding] = []
        for item in data:
            code = item.get("code") or "HADOLINT"
            findings.append(Finding(
                tool=self.name,
                rule_id=code,
                title=item.get("message") or code,
                severity=normalize_severity(_LEVEL.get(str(item.get("level", "")).lower(), "MEDIUM")),
                message=item.get("message") or "",
                file_path=item.get("file") or "",
                line=item.get("line"),
                end_line=None,
                cwe="",
                confidence="",
                category="sast",
                metadata={"column": item.get("column"), "level": item.get("level")},
            ))
        return findings
