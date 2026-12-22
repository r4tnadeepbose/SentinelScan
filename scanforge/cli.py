from __future__ import annotations
import argparse
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from scanforge.models import SEVERITY_ORDER, normalize_severity
from scanforge.scanners import ALL_SCANNERS, SCANNER_MAP
from scanforge.scanners.base import ScanResult
from scanforge.mappings import enrich_finding_dict


def render_table(results: list[ScanResult]) -> str:
    lines = []
    lines.append("")
    lines.append("ScanForge - Unified Security Scan Report")
    lines.append("=" * 72)
    total = 0
    for r in results:
        status = r.status.upper()
        lines.append(f"\n[{r.tool}] {status} ({len(r.findings)} findings)")
        if r.error and r.status != "success":
            lines.append(f"  ! {r.error}")
        for f in sorted(r.findings, key=lambda x: SEVERITY_ORDER.get(normalize_severity(x.severity), 0), reverse=True):
            loc = f.file_path
            if f.line:
                loc += f":{f.line}"
            sev = normalize_severity(f.severity)
            lines.append(f"  - [{sev}] {f.title}")
            if loc:
                lines.append(f"      location: {loc}")
            if f.rule_id:
                lines.append(f"      rule: {f.rule_id}")
        total += len(r.findings)

    # summary
    lines.append("\n" + "-" * 72)
    lines.append("Summary")
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0, "UNKNOWN": 0}
    for r in results:
        for f in r.findings:
            counts[normalize_severity(f.severity)] = counts.get(normalize_severity(f.severity), 0) + 1
    lines.append(f"Total findings: {total}")
    lines.append("By severity: " + ", ".join(f"{k}={v}" for k, v in counts.items() if v > 0 or k in ['CRITICAL','HIGH','MEDIUM','LOW']))
    lines.append("By tool: " + ", ".join(f"{r.tool}={len(r.findings)} ({r.status})" for r in results))
    lines.append("")
    return "\n".join(lines)


def to_json(results: list[ScanResult], target: str) -> dict[str, Any]:
    findings = []
    for r in results:
        for f in r.findings:
            findings.append(enrich_finding_dict(f.to_dict()))
    summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0, "UNKNOWN": 0}
    for f in findings:
        summary[normalize_severity(f.get("severity"))] = summary.get(normalize_severity(f.get("severity")), 0) + 1
    return {
        "tool": "ScanForge",
        "target": target,
        "total_findings": len(findings),
        "severity_summary": summary,
        "scanner_results": [
            {
                "tool": r.tool,
                "status": r.status,
                "findings_count": len(r.findings),
                "error": r.error,
                "command": r.command,
            }
            for r in results
        ],
        "findings": findings,
    }


def to_sarif(results: list[ScanResult], target: str) -> dict[str, Any]:
    rules = []
    rule_index = {}
    sarif_results = []
    for r in results:
        for f in r.findings:
            fd = f.to_dict()
            rid = fd.get("rule_id") or fd.get("title") or "finding"
            rule_key = f"{fd.get('tool')}::{rid}"
            if rule_key not in rule_index:
                rule_index[rule_key] = len(rules)
                rules.append({
                    "id": str(rid),
                    "name": str(rid)[:120],
                    "shortDescription": {"text": str(fd.get("title", rid))[:512]},
                    "fullDescription": {"text": str(fd.get("message", fd.get("title", rid)))[:1024]},
                    "properties": {"tool": fd.get("tool"), "category": fd.get("category"), "severity": fd.get("severity")},
                })
            level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note", "UNKNOWN": "warning"}.get(fd.get("severity", "UNKNOWN"), "warning")
            loc = fd.get("file_path") or ""
            region = {}
            if fd.get("line"):
                region["startLine"] = int(fd["line"])
            if fd.get("end_line"):
                region["endLine"] = int(fd["end_line"])
            sarif_results.append({
                "ruleId": str(rid),
                "ruleIndex": rule_index[rule_key],
                "level": level,
                "message": {"text": str(fd.get("message") or fd.get("title"))[:2000]},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": loc.replace("\\\\", "/")},
                        **({"region": region} if region else {}),
                    }
                }],
                "properties": {"tool": fd.get("tool"), "severity": fd.get("severity"), "category": fd.get("category")},
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ScanForge", "informationUri": "https://local.scanforge", "rules": rules}},
            "invocations": [{"executionSuccessful": True, "workingDirectory": {"uri": target}}],
            "results": sarif_results,
        }],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scanforge", description="ScanForge - unified security scanner (secrets, SAST, IaC)")
    parser.add_argument("command", choices=["scan", "list-tools", "intel"], help="Command to run")
    parser.add_argument("target", nargs="?", default=".", help="File or directory to scan (for scan) or intel action")
    parser.add_argument("--tools", default="all", help="Comma-separated tools to run (default: all). Options: gitleaks,trufflehog,semgrep,opengrep,checkov,terrascan")
    parser.add_argument("--format", choices=["table", "json", "sarif", "pdf", "html"], default="table", help="Output format (pdf/html = automated assessment report)")
    parser.add_argument("--output", "-o", help="Write report to file")
    parser.add_argument("--timeout", type=int, default=300, help="Per-tool timeout in seconds (default: 300)")
    parser.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="NONE", help="Exit with code 2 if findings at/above this severity exist")
    parser.add_argument("--cve", help="CVE ID for intel lookup (e.g. CVE-2024-3094)")
    parser.add_argument("--package", help="Package name for OSV lookup")
    parser.add_argument("--ecosystem", help="OSV ecosystem (npm, PyPI, Go, Maven, etc.)")
    parser.add_argument("--version", help="Package version for OSV lookup")
    parser.add_argument("--nvd-key", help="Optional NVD API key")
    args = parser.parse_args(argv)

    if args.command == "intel":
        from scanforge.intel import fetch_kev, lookup_kev, fetch_epss, lookup_nvd, query_osv
        action = (args.target or "").lower().strip()
        if action == "kev":
            data = fetch_kev(args.output)
            print(json.dumps({"count": len(data.get('vulnerabilities', [])), "catalogVersion": data.get('catalogVersion'), "saved_to": args.output}, indent=2))
            return 0
        if action == "epss":
            if not args.cve:
                print("--cve is required (comma-separated supported)")
                return 1
            cves = [x.strip() for x in args.cve.split(",") if x.strip()]
            print(json.dumps(fetch_epss(cves), indent=2))
            return 0
        if action == "nvd":
            if not args.cve:
                print("--cve is required")
                return 1
            print(json.dumps(lookup_nvd(args.cve, api_key=args.nvd_key), indent=2))
            return 0
        if action == "osv":
            if not args.package or not args.ecosystem:
                print("--package and --ecosystem are required")
                return 1
            print(json.dumps(query_osv(args.package, args.ecosystem, args.version), indent=2))
            return 0
        if action == "lookup":
            if not args.cve:
                print("--cve is required")
                return 1
            cve = args.cve.strip().upper()
            kev = lookup_kev(cve)
            epss = fetch_epss([cve])
            nvd = lookup_nvd(cve, api_key=args.nvd_key)
            print(json.dumps({"cve": cve, "kev": kev, "epss": epss, "nvd_total": nvd.get("totalResults")}, indent=2))
            return 0
        print("Usage: python -m scanforge intel <kev|epss|nvd|osv|lookup> [--cve CVE-..] [--package name --ecosystem PyPI] [--output file.json]")
        return 1

    if args.command == "list-tools":
        for s in ALL_SCANNERS:
            installed = "installed" if s.is_installed() else "not found"
            print(f"{s.name:12} [{s.category:7}] ({installed}) - binary: {s.binary}")
        return 0

    target = Path(args.target).resolve()
    if not target.exists():
        print(f"Target not found: {target}")
        return 1

    if args.tools.strip().lower() == "all":
        scanners = list(ALL_SCANNERS)
    else:
        names = [n.strip().lower() for n in args.tools.split(",") if n.strip()]
        scanners = []
        for n in names:
            if n not in SCANNER_MAP:
                print(f"Unknown tool: {n}. Available: {', '.join(SCANNER_MAP.keys())}")
                return 1
            scanners.append(SCANNER_MAP[n])

    results: list[ScanResult] = []
    print(f"[*] ScanForge scanning: {target}")
    print(f"[*] Tools: {', '.join(s.name for s in scanners)}")
    max_workers = min(5, max(1, len(scanners)))
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        future_map = {ex.submit(scanner.run, target, args.timeout): scanner for scanner in scanners}
        for fut in as_completed(future_map):
            scanner = future_map[fut]
            try:
                res = fut.result()
            except Exception as e:
                res = ScanResult(tool=scanner.name, status="failed", error=str(e))
            results.append(res)
            print(f"    -> {res.tool}: {res.status} ({len(res.findings)} findings)")
    # stable order
    order = {s.name: i for i, s in enumerate(scanners)}
    results.sort(key=lambda r: order.get(r.tool, 999))

    report_json = to_json(results, str(target))
    report_json["target_label"] = target.name

    if args.format in ("pdf", "html"):
        from scanforge.pdf_report import generate_html_report, generate_pdf_bytes
        if args.format == "pdf":
            data = generate_pdf_bytes(report_json)
            if not args.output:
                print("PDF output requires --output/-o <file.pdf>")
                return 1
            Path(args.output).write_bytes(data)
        else:
            output = generate_html_report(report_json)
            if args.output:
                Path(args.output).write_text(output, encoding="utf-8")
            else:
                print(output)
                output = None
        if args.output:
            print(f"\nReport written to: {args.output}")
    else:
        if args.format == "json":
            output = json.dumps(report_json, indent=2)
        elif args.format == "sarif":
            output = json.dumps(to_sarif(results, str(target)), indent=2)
        else:
            output = render_table(results)

        if args.output:
            Path(args.output).write_text(output, encoding="utf-8")
            print(f"\nReport written to: {args.output}")
        else:
            print(output)

    # exit code
    if args.fail_on != "NONE":
        threshold = SEVERITY_ORDER.get(args.fail_on, 99)
        for r in results:
            for f in r.findings:
                if SEVERITY_ORDER.get(normalize_severity(f.severity), 0) >= threshold:
                    return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
