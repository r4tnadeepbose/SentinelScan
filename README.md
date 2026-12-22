# SentinelScan

SentinelScan is a local security scanning dashboard that runs multiple open-source security tools against a project folder and shows the results in one place.

It combines **SAST, SCA, secrets scanning, IaC/config scanning**, and report generation into a simple local workflow: drop a folder/ZIP, run the scan, review findings, and export a report.

> Built for local use. Your source code is scanned on your machine.

---

## How it works (flow)

```mermaid
flowchart TD
    A["User drops project folder / ZIP"] --> B["SentinelScan web app receives input"]
    B --> C["Create temporary scan workspace"]
    C --> D["Run scanners in parallel"]

    D --> D1["Secrets<br/>Gitleaks / TruffleHog"]
    D --> D2["SAST (Code)<br/>Semgrep / Bandit / Gosec"]
    D --> D3["SCA (Dependencies)<br/>OSV-Scanner / Grype / pip-audit / npm-audit / Trivy"]
    D --> D4["IaC / Config<br/>Hadolint / Checkov / Terrascan / Kubescape"]

    D1 --> E["Collect tool outputs"]
    D2 --> E
    D3 --> E
    D4 --> E

    E --> F["Normalize findings into one format"]
    F --> G["Map to OWASP / CWE / MITRE / ASVS / WSTG / MASVS"]
    G --> H["Build scan report JSON"]
    H --> I["Show dashboard<br/>Summary / Charts / Findings / Details"]
    H --> J["Save history locally<br/>JSON + HTML"]
    H --> K["Export reports<br/>PDF / HTML / JSON / SARIF (CLI)"]

    classDef input fill:#0b3d91,stroke:#58a6ff,color:#ffffff,stroke-width:2px;
    classDef process fill:#111827,stroke:#60a5fa,color:#e5f0ff,stroke-width:2px;
    classDef secrets fill:#3f1d2e,stroke:#f472b6,color:#ffe4f1,stroke-width:2px;
    classDef sast fill:#1e1b4b,stroke:#818cf8,color:#e0e7ff,stroke-width:2px;
    classDef sca fill:#052e2b,stroke:#2dd4bf,color:#ccfbf1,stroke-width:2px;
    classDef iac fill:#3a2a05,stroke:#fbbf24,color:#fef3c7,stroke-width:2px;
    classDef engine fill:#2a1600,stroke:#fb923c,color:#ffedd5,stroke-width:2px;
    classDef output fill:#172554,stroke:#60a5fa,color:#dbeafe,stroke-width:2px;
    classDef report fill:#052e16,stroke:#4ade80,color:#dcfce7,stroke-width:2px;

    class A,B,C input;
    class D process;
    class D1 secrets;
    class D2 sast;
    class D3 sca;
    class D4 iac;
    class E,F,G,H engine;
    class I output;
    class J,K report;

    linkStyle default stroke:#8b949e,stroke-width:1.5px;
```

**Plain-text flow:**

```text
User drops project folder / ZIP
  -> SentinelScan web app receives input
  -> Create temporary scan workspace
  -> Run scanners in parallel
       - Secrets: Gitleaks, TruffleHog
       - SAST (Code): Semgrep, Bandit, Gosec
       - SCA (Dependencies): OSV-Scanner, Grype, pip-audit, npm-audit, Trivy
       - IaC / Config: Hadolint, Checkov, Terrascan, Kubescape
  -> Collect tool outputs
  -> Normalize findings into one format
  -> Map to OWASP / CWE / MITRE / ASVS / WSTG / MASVS
  -> Build scan report JSON
  -> Show dashboard (Summary / Charts / Findings / Details)
  -> Save history locally (JSON + HTML)
  -> Export reports (PDF / HTML / JSON / SARIF CLI)
```

---

## What is this tool?

SentinelScan is a lightweight DevSecOps/security assessment tool for developers and security learners who want a single dashboard instead of running many scanners separately.

It:
- runs multiple scanners in parallel
- normalizes findings into one format
- maps findings to security standards (OWASP, CWE, MITRE ATT&CK, ASVS, WSTG, MASVS)
- shows charts, tables, and detailed findings
- saves scan history locally
- exports **PDF / HTML / JSON** reports

The web UI is branded as **SentinelScan**. The Python package/module name in this repo is currently `scanforge`.

---

## What problems does it solve?

1. **Too many tools, too many outputs**  
   Security tools produce different formats and terminals. SentinelScan runs them together and shows one unified result.

2. **Hard to understand raw scanner output**  
   It organizes findings by severity, tool, category, file, OWASP mapping, CWE, and details so issues are easier to review.

3. **No quick local security report**  
   It generates shareable PDF/HTML/JSON reports locally after a scan.

4. **Manual repeated checks**  
   One click/folder drop can run secrets + SAST + SCA + IaC checks in parallel instead of manual one-by-one commands.

5. **Losing previous scan results**  
   SentinelScan stores scan history locally so you can reopen, download, or reload old reports.

---

## Features

- **Local web dashboard** (Flask)
- **Folder / ZIP scanning**
- **Parallel scanner execution**
- **Unified findings table** (filter, sort, copy, jump to details)
- **Charts** (severity, tool, category, OWASP, top files/rules)
- **Detailed findings view** with per-finding/per-tool copy
- **Scan history** (open/download/load/delete)
- **Reports**: PDF, HTML, JSON (and SARIF via CLI)
- **Security mappings**: OWASP Top 10, CWE, MITRE ATT&CK, ASVS 5.0.0, WSTG v4.2, MASVS
- **Clean-scan messaging**: clearly shows when a scan completed with no vulnerabilities found
- **Dark dashboard UI**

---

## Screenshots

### Scan workspace (home)
The main dashboard where you drop a folder/ZIP, choose a scan profile, and run the local scan.

![SentinelScan home scan workspace](docs/screenshots/01-home-scan-workspace.png)

### Scanner pipeline
Supported scanners are auto-detected and shown by category (Secrets, SAST, SCA, IaC/Config).

![SentinelScan scan pipeline](docs/screenshots/02-scan-pipeline.png)

### Scan progress
Real-time scan status with per-scanner progress.

![SentinelScan scan progress](docs/screenshots/03-scan-progress-complete.png)

### Results scorecard & summary
MobSF-style security score/grade, severity summary, and scan metadata after a scan completes.

![SentinelScan results scorecard](docs/screenshots/04-results-scorecard.png)

### Security charts
Visual breakdowns by severity, tool/category, OWASP mapping, and more.

![SentinelScan security charts](docs/screenshots/05-security-charts.png)

### Findings table
Filterable findings table with severity, tool, file, rule/CVE, and details.

![SentinelScan findings table](docs/screenshots/06-findings-table.png)

### Findings & PoC evidence
Detailed findings with vulnerable-code evidence (path, line, and highlighted snippet).

![SentinelScan PoC evidence](docs/screenshots/07-poc-evidence.png)

![SentinelScan PoC code snippet](docs/screenshots/08-poc-code-snippet.png)

### Scan history
Previous scans saved locally (JSON + HTML) with quick actions to reopen/download.

![SentinelScan scan history](docs/screenshots/09-scan-history.png)

### HTML report (export)
Standalone HTML security assessment report generated from scan results.

![SentinelScan HTML report](docs/screenshots/10-html-report.png)

![SentinelScan HTML report findings](docs/screenshots/11-html-report-findings.png)

---

## Supported scanners (auto-detected)

SentinelScan uses whichever supported tools are installed and available in your PATH (or local `bin` setup where applicable).

| Category | Tools |
|---|---|
| Secrets | Gitleaks, TruffleHog |
| SAST / Code | Semgrep, Bandit, Gosec |
| SCA / Dependencies | OSV-Scanner, Grype, pip-audit, npm-audit, Trivy |
| IaC / Config | Hadolint, Checkov, Terrascan, Kubescape |

If a tool is missing, SentinelScan skips it and continues with the rest.

---

## Requirements

- **Python 3.10+** (recommended)
- **pip**
- Security scanner binaries you want to use (optional but recommended)

Python packages used by this project:
- Flask
- matplotlib (for PDF chart rendering)

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/r4tnadeepbose/SentinelScan.git
cd SentinelScan
```

### 2. Install Python dependencies

#### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install flask matplotlib
```

#### macOS / Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install flask matplotlib
```

> You can also install scanner tools globally/system-wide. SentinelScan will detect available tools automatically.

---

## Install scanner tools (optional but recommended)

Install the scanners you need and make sure they are available in your system `PATH`.

Examples (pick what you need):

### Windows
- Use official releases / package managers (winget/choco/scoop) depending on the tool
- Put binaries in PATH, or place supported binaries in a local `bin/` folder if your setup uses it

### macOS (Homebrew examples)
```bash
brew install gitleaks semgrep trivy checkov hadolint osv-scanner grype terrascan
```

### Linux
Use your distro package manager or official release binaries for each scanner, then verify:

```bash
gitleaks version
semgrep --version
trivy --version
```

> Tool names/installation methods can vary by OS. The important part is: the command must be available in PATH.

---

## How to use

### Run the web dashboard

#### Windows
```powershell
python run.py
```

#### macOS / Linux
```bash
python3 run.py
```

Then open:

```text
http://127.0.0.1:5000
```

### Scan a project
1. Open the dashboard
2. Drop a project folder (or choose a ZIP)
3. Click **Run Scan**
4. Review:
   - Summary
   - Charts
   - Findings table
   - Detailed findings
5. Download report as **PDF / HTML / JSON**

### History
- Each scan is saved locally in the `history/` folder
- You can open/download/load/delete previous scans from the dashboard

---

## CLI usage

You can also run scans from the command line (module name is `scanforge`):

```bash
python -m scanforge scan <path> --out results.json --html report.html --sarif results.sarif --pdf report.pdf
```

Useful options:
- `--only gitleaks,semgrep,trivy` (run selected tools)
- `--skip checkov,terrascan` (skip tools)
- `--fail-on HIGH` (exit non-zero if findings meet threshold)

---

## Output & reports

SentinelScan generates:
- **Dashboard view** (interactive)
- **JSON** (machine-readable)
- **HTML** (shareable report)
- **PDF** (assessment-style report)
- **SARIF** (CLI)

Reports include:
- severity summary
- scanner coverage/status
- findings by tool/category
- OWASP Top 10 mapping
- detailed findings with file/rule/CWE/standards mapping

---

## Project structure (important files)

```text
.
|-- run.py                     # Web app (SentinelScan UI)
|-- scanforge/                 # Scanner engine / CLI / report logic
|   |-- scanners/              # Tool adapters
|   |-- cli.py                 # CLI scan runner
|   |-- mappings.py            # OWASP/CWE/MITRE/ASVS/WSTG/MASVS mappings
|   |-- pdf_report.py          # HTML/PDF report generation
|   `-- ...
|-- history/                   # Local saved scan reports
|-- demo-vulnerable/          # Vulnerable demo project (for testing scanners)
|-- demo-secure/               # Clean/secure demo project (should scan clean)
`-- demo-target/               # Small demo target
```

---

## Notes / limitations

- This is a **local static analysis** tool (no DAST/runtime exploitation).
- Results depend on which scanners are installed and the project type.
- Some findings may be false positives; always validate before fixing.
- If a scanner is not applicable (e.g., no Dockerfiles / no IaC), SentinelScan marks it accordingly.
- For clean projects, the dashboard/report will show that the scan completed with no vulnerabilities found.

---

## Troubleshooting

- **A tool is missing**: install it and ensure it is in PATH, then restart the app.
- **13/14 or partial tool runs**: check the scanner status/error in the dashboard (some tools may be not applicable or failed).
- **UI not updating after code changes**: hard refresh (`Ctrl+F5`).
- **PDF generation fails**: make sure `matplotlib` is installed.

---

## Security

- Scans run locally on your machine.
- Do not commit real secrets.
- If a real secret is detected, rotate/revoke it immediately.

See [SECURITY.md](SECURITY.md) for reporting/security notes.

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).

---

## Made by

Made by me.
