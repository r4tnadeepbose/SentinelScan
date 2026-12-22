from __future__ import annotations
from dataclasses import dataclass, asdict, field
from typing import Any, Optional


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "UNKNOWN": 0}


def normalize_severity(value: str | None) -> str:
    if not value:
        return "UNKNOWN"
    v = value.strip().upper()
    mapping = {
        "CRITICAL": "CRITICAL",
        "HIGH": "HIGH",
        "ERROR": "HIGH",
        "MEDIUM": "MEDIUM",
        "MODERATE": "MEDIUM",
        "WARNING": "MEDIUM",
        "LOW": "LOW",
        "INFO": "INFO",
        "INFORMATIONAL": "INFO",
        "NOTE": "INFO",
    }
    return mapping.get(v, "UNKNOWN")


@dataclass
class Finding:
    tool: str
    rule_id: str
    title: str
    severity: str
    message: str
    file_path: str = ""
    line: Optional[int] = None
    end_line: Optional[int] = None
    cwe: str = ""
    confidence: str = ""
    category: str = ""  # secrets|sast|iac
    code_snippet: str = ""
    recommendation: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = normalize_severity(self.severity)
        return d
