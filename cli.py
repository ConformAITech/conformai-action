#!/usr/bin/env python3
import os
import sys
import argparse
import re
import json

EXCLUDE_DIRS = {".git", "venv", "env", "node_modules", "__pycache__"}

class LocalLinter:
    def __init__(self, target_path: str):
        self.target_path = target_path
        self.findings = []
        self.scanned_count = 0
        self.scores = {"AI Act": 100, "GDPR": 100, "Ops/Cloud": 100, "Ops/Policy": 100}

    def add_finding(self, file: str, title: str, directive: str, severity: str, law: str, remediation: str, points: int = 10):
        if directive in self.scores:
            self.scores[directive] = max(0, self.scores[directive] - points)
        self.findings.append({
            "file": file,
            "title": title,
            "directive": directive,
            "severity": severity,
            "law": law,
            "remediation": remediation
        })

    def read_file(self, path: str) -> str:
        try:
            if path.endswith('.pdf'):
                import pypdf
                from io import BytesIO
                with open(path, 'rb') as f:
                    reader = pypdf.PdfReader(BytesIO(f.read()))
                    return "".join(page.extract_text() or "" for page in reader.pages)
            elif path.endswith('.docx'):
                import docx
                from io import BytesIO
                with open(path, 'rb') as f:
                    doc = docx.Document(BytesIO(f.read()))
                    return "\n".join(p.text for p in doc.paragraphs)
            else:
                with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                    return f.read()
        except Exception:
            return ""

    def audit_file(self, path: str):
        self.scanned_count += 1
        content = self.read_file(path)
        if not content:
            return

        filename = os.path.basename(path).lower()

        # 1. AI Act Scans
        if path.endswith(('.json', '.js', '.ts', '.py')):
            if any(re.search(p, content, re.I) for p in [r'import\s+.*openai', r'import\s+.*google.*generative', r'require\s+.*openai', r'transformers|tensorflow|torch']):
                self.add_finding(path, "AI Model SDK Reference Detected", "AI Act", "warning", "Article 4", "Log system weights and safety metrics.", 10)

        if path.endswith(('.js', '.ts', '.py', '.html', '.txt')):
            if any(re.search(p, content, re.I) for p in [r'biometric', r'facial\s*recognition', r'hiring\s*filter', r'credit\s*score']):
                self.add_finding(path, "High-Risk AI System Category Flagged", "AI Act", "critical", "Annex III", "Execute pre-market audit and log human override.", 20)

            # 2. GDPR Scans
            if any(re.search(p, content, re.I) for p in [r'connect\.facebook\.net', r'fbq\(', r'google-analytics\.com', r'gtag\(']):
                self.add_finding(path, "Unconsented Third Party Tracker", "GDPR", "critical", "Article 6", "Load trackers dynamically only after cookie consent.", 20)

            if any(re.search(p, content, re.I) for p in [r'api\.us-east', r'telemetry\.us', r'analytics\.com/log']):
                self.add_finding(path, "Non-EU Telemetry Transfer", "GDPR", "critical", "Chapter V", "Implement EU proxy server to scrub cross-border transfers.", 20)

        # 3. Ops Scans (Terraform / Cloud)
        if path.endswith(('.tf', '.json', '.tfstate', '.yaml')):
            if "resource" in content or "provider" in content or "aws_" in content:
                regions = re.findall(r'(us-east-1|us-west-2|us-central1|asia-east)', content, re.I)
                if regions:
                    self.add_finding(path, f"Non-EU Cloud Data Residency ({regions[0]})", "Ops/Cloud", "critical", "Article 44", "Shift region to EU zones (e.g. eu-west-1).", 20)
                if re.search(r'"storage_encrypted"\s*:\s*false', content, re.I):
                    self.add_finding(path, "Unencrypted Storage Resource", "Ops/Cloud", "warning", "Article 32", "Enable storage_encrypted=true.", 10)

        # 4. Policy Scans
        if "policy" in filename or "handbook" in filename:
            if not re.search(r'(dpo|data protection officer|dpd)', content, re.I):
                self.add_finding(path, "Missing DPO Designation Contact", "Ops/Policy", "warning", "Article 37", "Add DPO contact information.", 10)
            if not re.search(r'(retention|conserve|guardar|plazo|limit)', content, re.I):
                self.add_finding(path, "Missing Storage Limitation Schedules", "Ops/Policy", "critical", "Article 5(1)(e)", "Define explicit data retention periods.", 20)

    def scan(self):
        if os.path.isfile(self.target_path):
            self.audit_file(self.target_path)
            return
        for root, dirs, files in os.walk(self.target_path):
            dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]
            for f in files:
                path = os.path.join(root, f)
                self.audit_file(path)

    def get_summary(self):
        ai = self.scores["AI Act"]
        gdpr = self.scores["GDPR"]
        ops = round((self.scores["Ops/Cloud"] + self.scores["Ops/Policy"]) / 2)
        health = round((ai + gdpr + ops) / 3)
        return health, ai, gdpr, ops

    def report_table(self):
        health, ai, gdpr, ops = self.get_summary()
        print(f"\n{'='*80}\n           CONFORMAI COMPLIANCE LINTER REPORT\n{'='*80}")
        print(f"Health Score: {health}% [AI Act: {ai}% | GDPR: {gdpr}% | Ops: {ops}%]")
        print(f"Scanned Files: {self.scanned_count} | Infractions: {len(self.findings)}\n{'-'*80}")
        for f in self.findings:
            print(f"{os.path.basename(f['file'])[:20]:<20} | {f['directive']:<10} | {f['severity']:<8} | {f['law'][:20]:<20} | {f['remediation'][:30]}")
        print("="*80 + "\n")

    def report_json(self):
        health, ai, gdpr, ops = self.get_summary()
        print(json.dumps({
            "summary": {
                "files_scanned": self.scanned_count,
                "score": f"{health}%",
                "breakdown": {"ai_act": f"{ai}%", "gdpr": f"{gdpr}%", "ops": f"{ops}%"}
            },
            "findings": self.findings
        }, indent=2))

def main_cli():
    parser = argparse.ArgumentParser(description="ConformAI command-line linter.")
    parser.add_argument("path", nargs="?", default=".", help="Target to scan")
    parser.add_argument("--output", choices=["table", "json"], default="table")
    parser.add_argument("--repo-name", default=None)
    parser.add_argument("--branch", default="main")
    parser.add_argument("--owner", default=None)
    parser.add_argument("--api-token", default=None)
    
    args = parser.parse_args()
    linter = LocalLinter(args.path)
    linter.scan()
    
    if args.output == "json":
        linter.report_json()
    else:
        linter.report_table()

    api_token = os.getenv("CONFORMAI_API_TOKEN") or args.api_token
    if api_token:
        try:
            import requests
        except ImportError:
            print("⚠️ requests library required for reporting.")
            sys.exit(1)
            
        health, ai, gdpr, ops = linter.get_summary()
        payload = {
            "repo_name": args.repo_name or os.path.basename(os.path.abspath(args.path)) or "local",
            "owner": args.owner,
            "branch": args.branch,
            "score_ai": ai,
            "score_gdpr": gdpr,
            "score_ops": ops,
            "files_scanned": linter.scanned_count,
            "findings": [{
                "fileName": os.path.basename(f["file"]),
                "title": f["title"],
                "directive": f["directive"],
                "severity": f["severity"],
                "law": f["law"],
                "remediation": f["remediation"]
            } for f in linter.findings]
        }
        
        url = (os.getenv("CONFORMAI_API_URL") or "https://conformai.tech").rstrip('/') + "/api/github/action-report"
        try:
            res = requests.post(url, headers={"X-ConformAI-Token": api_token}, json=payload, timeout=15)
            if res.status_code == 200:
                print("✅ Compliance run registered successfully!")
            else:
                print(f"❌ Registration failed: {res.status_code} - {res.text}")
        except Exception as e:
            print(f"❌ Network error: {e}")

if __name__ == "__main__":
    main_cli()
