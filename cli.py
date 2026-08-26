#!/usr/bin/env python3
import os
import sys
import argparse
import re
import json
from typing import List, Dict, Any

# --- Standalone Compliance Scanner Rules ---
AI_ACT_IMPORT_PATTERNS = [
    r'"openai"', r'"@google/generative-ai"', r'"@anthropic-ai/sdk"', 
    r'import\s+.*openai', r'import\s+.*google.*generative',
    r'require\s+.*openai',
    r'transformers', r'tensorflow', r'torch'
]

AI_ACT_HIGH_RISK_KEYWORDS = [
    r'biometric', r'facial\s*recognition', r'hiring\s*filter', 
    r'resume\s*screening', r'credit\s*score', r'loan\s*approval',
    r'recruitment\s*decision'
]

GDPR_TRACKER_SCRIPTS = [
    r'connect\.facebook\.net', r'fbq\(\'init\'', r'fbevents\.js',
    r'google-analytics\.com/analytics\.js', r'gtag\(\'config\'',
    r'tiktok\.com/sdk', r'amplitude\.com/libs'
]

GDPR_NON_EU_ENDPOINTS = [r'api\.us-east', r'telemetry\.us', r'analytics\.com/log']

def extract_text_from_pdf(file_bytes) -> str:
    try:
        import pypdf
        from io import BytesIO
        reader = pypdf.PdfReader(BytesIO(file_bytes))
        text = ""
        for page in reader.pages:
            text += page.extract_text() or ""
        return text
    except Exception:
        return ""

def extract_text_from_docx(file_bytes) -> str:
    try:
        import docx
        from io import BytesIO
        doc = docx.Document(BytesIO(file_bytes))
        return "\n".join([p.text for p in doc.paragraphs])
    except Exception:
        return ""

# List of folders to ignore during scanner walks to prevent processing massive asset folders
EXCLUDE_DIRS = {".git", "venv", "env", "node_modules", "__pycache__"}

class LocalLinter:
    def __init__(self, target_path: str):
        self.target_path = target_path
        self.findings = []
        self.scanned_count = 0
        self.ai_score = 100
        self.gdpr_score = 100
        self.ops_score = 100

    def should_ignore(self, path: str) -> bool:
        parts = path.split(os.sep)
        return any(ignored in parts for ignored in EXCLUDE_DIRS)

    def scan_directory(self):
        if os.path.isfile(self.target_path):
            self.audit_single_file(self.target_path)
            return

        for root, dirs, files in os.walk(self.target_path):
            # Prune directory search path
            dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]
            
            for file in files:
                full_path = os.path.join(root, file)
                if self.should_ignore(full_path):
                    continue
                self.audit_single_file(full_path)

    def audit_single_file(self, file_path: str):
        self.scanned_count += 1
        filename = os.path.basename(file_path)
        
        # Read text content
        content = ""
        try:
            if file_path.endswith('.pdf'):
                with open(file_path, 'rb') as f:
                    content = extract_text_from_pdf(f.read())
            elif file_path.endswith('.docx'):
                with open(file_path, 'rb') as f:
                    content = extract_text_from_docx(f.read())
            else:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
        except Exception as e:
            # Skip unreadable files (binary files, images, logs)
            return

        # 1. RUN CODE SCANS
        if file_path.endswith(('.json', '.js', '.ts', '.py')):
            # AI Act SDK references
            if any(re.search(pat, content, re.IGNORECASE) for pat in AI_ACT_IMPORT_PATTERNS):
                self.ai_score -= 10
                self.findings.append({
                    "file": file_path,
                    "title": "AI Model SDK Reference Detected",
                    "directive": "AI Act",
                    "severity": "warning",
                    "law": "Article 4 (Governance)",
                    "remediation": "Log system weights, endpoints, and register the safety benchmark pipeline."
                })

        if file_path.endswith(('.js', '.ts', '.py', '.html', '.txt')):
            # High Risk keywords
            if any(re.search(pat, content, re.IGNORECASE) for pat in AI_ACT_HIGH_RISK_KEYWORDS):
                self.ai_score -= 20
                self.findings.append({
                    "file": file_path,
                    "title": "High-Risk AI System Category Flagged",
                    "directive": "AI Act",
                    "severity": "critical",
                    "law": "Annex III (High-Risk Systems)",
                    "remediation": "Execute a pre-market audit and log human override overrides."
                })

            # GDPR tracker scripts
            if any(re.search(pat, content, re.IGNORECASE) for pat in GDPR_TRACKER_SCRIPTS):
                self.gdpr_score -= 20
                self.findings.append({
                    "file": file_path,
                    "title": "Unconsented Third Party Tracker",
                    "directive": "GDPR",
                    "severity": "critical",
                    "law": "Article 6 & ePrivacy",
                    "remediation": "Load tracking code dynamically only after explicit cookie preference accepts."
                })

            # Non-EU telemetry leaks
            if any(re.search(pat, content, re.IGNORECASE) for pat in GDPR_NON_EU_ENDPOINTS):
                self.gdpr_score -= 20
                self.findings.append({
                    "file": file_path,
                    "title": "Non-EU Cross-Border Telemetry Transfer",
                    "directive": "GDPR",
                    "severity": "critical",
                    "law": "Chapter V (Transfers)",
                    "remediation": "Implement an EU data proxy to scrub client IP coordinates."
                })

        # 2. RUN INFRASTRUCTURE CONFIG SCANS
        if file_path.endswith(('.tf', '.json', '.tfstate', '.yaml')):
            # Filter non-infrastructure JSONs
            if "resource" in content or "provider" in content or "aws_" in content:
                # Cloud residency
                non_eu_regions = re.findall(r'(us-east-1|us-west-2|us-central1|asia-east|ap-southeast)', content, re.IGNORECASE)
                if non_eu_regions:
                    self.ops_score -= 20
                    self.findings.append({
                        "file": file_path,
                        "title": f"Non-EU Cloud Data Residency ({', '.join(set(non_eu_regions))})",
                        "directive": "Ops/Cloud",
                        "severity": "critical",
                        "law": "Article 44 & Schrems II",
                        "remediation": "Shift infrastructure zone to AWS Spain (eu-south-2) or GCP Madrid."
                    })

                # Cloud encryption
                if re.search(r'"storage_encrypted"\s*:\s*false', content, re.IGNORECASE) or re.search(r'"sse_algorithm"\s*:\s*null', content, re.IGNORECASE):
                    self.ops_score -= 10
                    self.findings.append({
                        "file": file_path,
                        "title": "Unencrypted Storage Database / Bucket",
                        "directive": "Ops/Cloud",
                        "severity": "warning",
                        "law": "Article 32 (Security)",
                        "remediation": "Set storage_encrypted=true and associate KMS key permissions."
                    })

        # 3. RUN POLICY DOCUMENT SCANS
        if "policy" in filename.lower() or "handbook" in filename.lower():
            # Regex policy check
            if not re.search(r'(dpo|data protection officer|delegado de protección de datos|dpd)', content, re.IGNORECASE):
                self.ops_score -= 10
                self.findings.append({
                    "file": file_path,
                    "title": "Missing DPO Designation Contact",
                    "directive": "Ops/Policy",
                    "severity": "warning",
                    "law": "Article 37 (DPO)",
                    "remediation": "Add your Data Protection Officer name and email 'dpo@company.eu' to privacy notice."
                })
            if not re.search(r'(retention|conserve|guardar|plazo|duration|keep.*year)', content, re.IGNORECASE):
                self.ops_score -= 20
                self.findings.append({
                    "file": file_path,
                    "title": "Missing Storage Limitation Schedules",
                    "directive": "Ops/Policy",
                    "severity": "critical",
                    "law": "Article 5(1)(e)",
                    "remediation": "Add an explicit data retention limit notice (e.g. purging database after 90 days)."
                })

    def print_text_table(self):
        print("\n" + "=" * 100)
        print("                        CONFORMAI COMPLIANCE CLI RUNNER OUTPUT")
        print("=" * 100)
        print(f"{'Target Path':<20} : {self.target_path}")
        print(f"{'Files Scanned':<20} : {self.scanned_count}")
        print(f"{'Infractions Found':<20} : {len(self.findings)}")
        print("-" * 100)
        
        if not self.findings:
            print("🎉 COMPLIANT: Codebase, cloud configurations, and policies align with EU directives.")
            print("=" * 100 + "\n")
            return

        # Table Headers
        print(f"{'Asset File':<20} | {'Directive':<10} | {'Severity':<8} | {'Legal Law Reference':<25} | {'Remediation'}")
        print("-" * 100)
        
        for f in self.findings:
            file_name = os.path.basename(f["file"])
            title_str = f["title"]
            # Truncate strings to prevent wrapping lines breaking alignment
            file_disp = (file_name[:17] + "...") if len(file_name) > 20 else file_name
            law_disp = (f["law"][:22] + "...") if len(f["law"]) > 25 else f["law"]
            remediation_disp = (f["remediation"][:27] + "...") if len(f["remediation"]) > 30 else f["remediation"]
            
            sev_color_marker = "🚨 " if f["severity"] == "critical" else "⚠️ "
            
            print(f"{file_disp:<20} | {f['directive']:<10} | {sev_color_marker + f['severity']:<8} | {law_disp:<25} | {remediation_disp}")
            
        print("-" * 100)
        global_health = round((max(0, self.ai_score) + max(0, self.gdpr_score) + max(0, self.ops_score)) / 3)
        print(f"Overall Compliance Health Score: {global_health}% [AI Act: {max(0, self.ai_score)}% | GDPR: {max(0, self.gdpr_score)}% | Ops: {max(0, self.ops_score)}%]")
        print("=" * 100 + "\n")

    def print_json(self):
        global_health = round((max(0, self.ai_score) + max(0, self.gdpr_score) + max(0, self.ops_score)) / 3)
        report = {
            "summary": {
                "target_path": self.target_path,
                "files_scanned": self.scanned_count,
                "infractions_count": len(self.findings),
                "compliance_score": f"{global_health}%",
                "breakdown": {
                    "ai_act": f"{max(0, self.ai_score)}%",
                    "gdpr": f"{max(0, self.gdpr_score)}%",
                    "ops": f"{max(0, self.ops_score)}%"
                }
            },
            "findings": self.findings
        }
        print(json.dumps(report, indent=2))

def main_cli():
    parser = argparse.ArgumentParser(description="ConformAI command-line linter for local compliance checking.")
    parser.add_argument("path", nargs="?", default=".", help="Directory folder or single file target to scan (default: current directory)")
    parser.add_argument("--output", choices=["table", "json"], default="table", help="Render formats: table output or raw JSON (default: table)")
    parser.add_argument("--repo-name", default=None, help="Name of the repository being scanned")
    parser.add_argument("--branch", default="main", help="Code branch name being scanned")
    parser.add_argument("--owner", default=None, help="Repository owner name")
    parser.add_argument("--api-token", default=None, help="ConformAI API token")
    
    args = parser.parse_args()
    
    linter = LocalLinter(args.path)
    linter.scan_directory()
    
    if args.output == "json":
        linter.print_json()
    else:
        linter.print_text_table()

    # Dispatch compliance dashboard update if token is present
    api_token = os.getenv("CONFORMAI_API_TOKEN") or args.api_token
    if api_token:
        # Import requests dynamically to prevent external module packaging requirements on basic CLI use
        try:
            import requests
        except ImportError:
            print("⚠️ Python 'requests' library is required to report compliance runs to dashboard.")
            sys.exit(1)
            
        score_ai = max(0, linter.ai_score)
        score_gdpr = max(0, linter.gdpr_score)
        score_ops = max(0, linter.ops_score)
        
        # Format infractions to align with db schema
        findings_payload = []
        for f in linter.findings:
            findings_payload.append({
                "fileName": os.path.basename(f["file"]),
                "title": f["title"],
                "directive": f["directive"],
                "severity": f["severity"],
                "law": f["law"],
                "description": f.get("description", ""),
                "remediation": f["remediation"]
            })
            
        # Default repo name to folder basename if not provided
        repo_name = args.repo_name or os.path.basename(os.path.abspath(args.path))
        if repo_name == "." or not repo_name:
            repo_name = "local-codebase"
            
        payload = {
            "repo_name": repo_name,
            "owner": args.owner,
            "branch": args.branch,
            "score_ai": score_ai,
            "score_gdpr": score_gdpr,
            "score_ops": score_ops,
            "files_scanned": linter.scanned_count,
            "findings": findings_payload
        }
        
        api_url = os.getenv("CONFORMAI_API_URL") or "https://conformai.tech"
        report_endpoint = f"{api_url.rstrip('/')}/api/github/action-report"
        
        print(f"📡 Sending compliance run telemetry to dashboard: {report_endpoint}")
        try:
            res = requests.post(
                report_endpoint,
                headers={"X-ConformAI-Token": api_token, "Content-Type": "application/json"},
                json=payload,
                timeout=15.0
            )
            if res.status_code == 200:
                print("✅ Compliance run successfully registered in ConformAI Ledger!")
            else:
                print(f"❌ Failed to register run: status={res.status_code}, response={res.text}")
        except Exception as e:
            print(f"❌ Network connection error reporting run: {e}")

if __name__ == "__main__":
    main_cli()
