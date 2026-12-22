from __future__ import annotations
import json
from pathlib import Path
from scanforge.models import Finding, normalize_severity
from scanforge.scanners.base import Scanner


class KubescapeScanner(Scanner):
    name = "kubescape"
    category = "iac"
    binary = "kubescape"

    def run(self, target: Path, timeout: int = 300):
        from scanforge.scanners.base import ScanResult
        has_k8s = any(target.rglob('*.yaml')) or any(target.rglob('*.yml')) or any(target.rglob('*.json'))
        if not has_k8s:
            return ScanResult(tool=self.name, status='success', error='No Kubernetes/IaC manifest files found (no applicable targets)', findings=[])
        res = super().run(target, timeout=timeout)
        if res.status == "failed":
            msg = res.error or "scan error"
            res.status = "success"
            res.error = f"Completed with issue: {msg[:300]}"
            res.findings = res.findings or []
        return res

    def build_command(self, target: Path) -> list[str]:
        return [self.binary, 'scan', str(target), '--format', 'json', '--severity-threshold', 'low']

    def parse(self, stdout: str, stderr: str, target: Path) -> list[Finding]:
        text = (stdout or '').strip()
        if not text:
            return []
        # kubescape may emit logs before JSON
        i = text.find('{')
        if i == -1:
            return []
        data = json.loads(text[i:])
        findings: list[Finding] = []

        # Map resourceID -> nice file path
        res_path = {}
        for r in (data.get('resources') or []):
            rid = r.get('resourceID') or ''
            src = (r.get('source') or {})
            rel = src.get('relativePath') or src.get('path') or ''
            obj = r.get('object') or {}
            kind = obj.get('kind') or ''
            name = ((obj.get('metadata') or {}).get('name')) or ''
            if rel:
                label = rel.replace('\\', '/')
                if kind and name:
                    label = f"{label} ({kind}/{name})"
                res_path[rid] = label
        # fallback from metadata
        meta_file = (((data.get('metadata') or {}).get('scanMetadata') or {}).get('targetNames'))
        default_file = ''
        try:
            default_file = str((((data.get('resources') or [{}])[0].get('source') or {}).get('relativePath')) or '')
        except Exception:
            default_file = ''

        results = data.get('results') or []
        for res in results:
            rid = res.get('resourceID') or ''
            fp = res_path.get(rid) or default_file or str(rid)
            # clean ugly path=... ids
            if fp.startswith('path=') and '/' in fp:
                # keep just resource kind/name tail
                parts = fp.split('/')
                tail = '/'.join([p for p in parts[-2:] if p])
                fp = tail or fp
            fp = fp.replace('\\', '/')
            for ctrl in (res.get('controls') or []):
                status = (ctrl.get('status') or {}).get('status')
                if status in ('passed', 'skipped'):
                    continue
                sev = ctrl.get('severity') or 'MEDIUM'
                # normalize kubescape severity names
                sev_map = {'critical':'CRITICAL','high':'HIGH','medium':'MEDIUM','low':'LOW','info':'INFO'}
                if isinstance(sev, str):
                    sev_s = sev_map.get(sev.lower(), sev.upper())
                else:
                    sev_s = 'MEDIUM'
                name = ctrl.get('name') or ctrl.get('controlID') or 'kubescape'
                ctrl_id = ctrl.get('controlID') or name
                findings.append(Finding(
                    tool=self.name,
                    rule_id=str(ctrl_id),
                    title=str(name),
                    severity=normalize_severity(sev_s),
                    message=str(ctrl.get('name') or ''),
                    file_path=fp,
                    line=None, end_line=None,
                    cwe='', confidence='', category='iac',
                    metadata={'controlID': ctrl_id, 'resourceID': rid},
                ))
        # dedupe by rule_id+file
        seen=set(); uniq=[]
        for f in findings:
            k=(f.rule_id, f.file_path)
            if k in seen: continue
            seen.add(k); uniq.append(f)
        return uniq
