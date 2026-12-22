"""Vulnerability intelligence helpers (CVE/NVD/OSV/KEV/EPSS).

Starter integration for ScanForge:
- CISA KEV feed (known exploited vulnerabilities)
- FIRST EPSS API (exploit probability)
- NVD CVE API 2.0 (CVSS/CWE/CPE enrichment)
- OSV API (package/advisory lookup)

Use responsibly and respect API rate limits.
"""

from __future__ import annotations
import json
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"


def _get_json(url: str, headers: dict[str, str] | None = None, timeout: int = 30) -> Any:
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "ScanForge/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _post_json(url: str, payload: dict[str, Any], timeout: int = 30) -> Any:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "User-Agent": "ScanForge/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def fetch_kev(cache_path: str | Path | None = None) -> dict[str, Any]:
    data = _get_json(KEV_URL)
    if cache_path:
        Path(cache_path).write_text(json.dumps(data, indent=2), encoding="utf-8")
    return data


def lookup_kev(cve_id: str, kev_data: dict[str, Any] | None = None) -> dict[str, Any] | None:
    kev = kev_data or fetch_kev()
    cve_id = cve_id.upper().strip()
    for item in kev.get("vulnerabilities", []):
        if str(item.get("cveID", "")).upper() == cve_id:
            return item
    return None


def fetch_epss(cve_ids: list[str]) -> list[dict[str, Any]]:
    ids = ",".join(c.upper().strip() for c in cve_ids if c.strip())
    if not ids:
        return []
    url = EPSS_URL + "?" + urllib.parse.urlencode({"cve": ids})
    data = _get_json(url)
    return data.get("data", [])


def lookup_nvd(cve_id: str, api_key: str | None = None) -> dict[str, Any]:
    cve_id = cve_id.upper().strip()
    url = NVD_CVE_URL + "?" + urllib.parse.urlencode({"cveId": cve_id})
    headers = {"User-Agent": "ScanForge/0.1"}
    if api_key:
        headers["apiKey"] = api_key
    return _get_json(url, headers=headers)


def query_osv(package: str, ecosystem: str, version: str | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {"package": {"name": package, "ecosystem": ecosystem}}
    if version:
        payload["version"] = version
    return _post_json(OSV_QUERY_URL, payload)
