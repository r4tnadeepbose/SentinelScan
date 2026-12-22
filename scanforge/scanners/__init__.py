from scanforge.scanners.gitleaks import GitleaksScanner
from scanforge.scanners.trufflehog import TruffleHogScanner
from scanforge.scanners.semgrep import SemgrepScanner, OpenGrepScanner
from scanforge.scanners.checkov import CheckovScanner
from scanforge.scanners.terrascan import TerrascanScanner
from scanforge.scanners.trivy import TrivyScanner
from scanforge.scanners.osv_scanner import OSVScanner
from scanforge.scanners.grype import GrypeScanner
from scanforge.scanners.bandit_scanner import BanditScanner
from scanforge.scanners.hadolint import HadolintScanner
from scanforge.scanners.gosec_scanner import GosecScanner
from scanforge.scanners.pip_audit_scanner import PipAuditScanner
from scanforge.scanners.kubescape_scanner import KubescapeScanner
from scanforge.scanners.npm_audit_scanner import NpmAuditScanner

# Pipeline order: secrets -> SAST -> SCA -> IaC/misconfig
ALL_SCANNERS = [
    GitleaksScanner(),
    TruffleHogScanner(),
    SemgrepScanner(),
    BanditScanner(),
    GosecScanner(),
    HadolintScanner(),
    OSVScanner(),
    GrypeScanner(),
    PipAuditScanner(),
    NpmAuditScanner(),
    TrivyScanner(),
    CheckovScanner(),
    TerrascanScanner(),
    KubescapeScanner(),
]
# OpenGrep removed from default pipeline: no Windows binary/release.
# (Adapter remains in scanforge/scanners/semgrep.py if a compatible binary is installed.)


SCANNER_MAP = {s.name: s for s in ALL_SCANNERS}
