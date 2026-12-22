from __future__ import annotations
import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from scanforge.models import Finding


def _extra_bin_dirs() -> list[str]:
    # Look for a bundled bin folder next to the project/package.
    here = Path(__file__).resolve()
    candidates = [
        here.parents[2] / "bin",          # <project>/bin
        here.parents[1] / "bin",          # <package>/bin
    ]
    return [str(p) for p in candidates if p.exists()]


def _which(binary: str) -> str | None:
    path = os.environ.get("PATH", "")
    extra = os.pathsep.join(_extra_bin_dirs())
    if extra:
        path = path + os.pathsep + extra
    return shutil.which(binary, path=path)


@dataclass
class ScanResult:
    tool: str
    status: str  # success|skipped|failed
    findings: list[Finding] = field(default_factory=list)
    error: str = ""
    command: list[str] = field(default_factory=list)
    raw_count: int = 0


class Scanner:
    name: str = "base"
    category: str = ""
    binary: str = ""

    def is_installed(self) -> bool:
        return _which(self.binary) is not None

    def build_command(self, target: Path) -> list[str]:
        raise NotImplementedError

    def parse(self, stdout: str, stderr: str, target: Path) -> list[Finding]:
        raise NotImplementedError

    def _resolve_command(self, cmd: list[str]) -> list[str]:
        """Resolve binary for Windows .cmd/.bat shims."""
        if not cmd:
            return cmd
        resolved = _which(cmd[0]) or cmd[0]
        full = [resolved] + cmd[1:]
        if os.name == "nt":
            lower = resolved.lower()
            if lower.endswith((".cmd", ".bat")):
                return ["cmd.exe", "/c"] + full
        return full

    def run(self, target: Path, timeout: int = 300) -> ScanResult:
        if not self.is_installed():
            return ScanResult(tool=self.name, status="skipped", error=f"{self.binary} not found in PATH")
        cmd = self.build_command(target)
        run_cmd = self._resolve_command(cmd)
        try:
            env = os.environ.copy()
            # speed/privacy tweaks
            env.setdefault("SEMGREP_USER_AGENT_APPEND", "scanforge")
            env.setdefault("GIT_TERMINAL_PROMPT", "0")
            env.setdefault("PIP_DISABLE_PIP_VERSION_CHECK", "1")
            proc = subprocess.run(
                run_cmd,
                cwd=str(target),
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=False,
                env=env,
            )
        except subprocess.TimeoutExpired:
            return ScanResult(tool=self.name, status="failed", error=f"Timed out after {timeout}s", command=cmd)
        except Exception as e:
            return ScanResult(tool=self.name, status="failed", error=str(e), command=cmd)

        # Many scanners exit non-zero when findings exist; parse stdout regardless.
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        try:
            findings = self.parse(stdout, stderr, target)
            status = "success"
            err = ""
            if proc.returncode != 0 and not findings:
                # non-zero with no parseable findings may indicate an execution error
                err = (stderr.strip() or stdout.strip() or f"exit code {proc.returncode}")[:1000]
                # keep success if we got findings; otherwise mark failed
                status = "failed"
        except Exception as e:
            findings = []
            status = "failed"
            err = f"Parse error: {e}. stderr={(stderr or '')[:500]}"

        return ScanResult(tool=self.name, status=status, findings=findings, error=err, command=cmd, raw_count=len(findings))


def load_json_safely(text: str) -> Any:
    text = text.strip()
    if not text:
        return None
    return json.loads(text)
