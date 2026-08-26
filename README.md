# ConformAI Compliance Linter GitHub Action

Automate checks on your codebase, cloud infrastructure configurations, and corporate policies against EU regulatory frameworks (such as the **EU AI Act** and **GDPR**) directly within your GitHub Actions workflow.

This action runs a lightweight, zero-dependency linter locally inside your runner container and reports the compliance scorecards and infractions back to your ConformAI private dashboard.

---

## 🚀 Features

*   **GDPR Third-Party Pixel Audit:** Flags tracking pixels (Facebook, Google Analytics, Amplitude) loaded without explicit consent setups.
*   **EU Data Residency Checks:** Parses Terraform, JSON, and YAML cloud configurations to ensure servers are located in EU zones.
*   **Unencrypted Cloud Storage Warnings:** Scans for unencrypted AWS S3 or Google Cloud storage resources.
*   **EU AI Act Import Detection:** Flags unauthorized generative AI SDKs and imports (OpenAI, Google Generative AI, Anthropic).
*   **AI System Risk Classification:** Detects high-risk keyword combinations (biometric, resume screening, facial recognition).
*   **Corporate Policy Audits:** Analyzes privacy policies or employee handbooks (.txt, .md, .pdf, .docx) to confirm the presence of Data Protection Officer (DPO) contacts and data retention schedules.

---

## 📦 Usage

Add the following workflow file to your repository at `.github/workflows/conformai.yml`:

```yaml
name: ConformAI Compliance Linter

on:
  push:
    branches: [ main, develop ]
  pull_request:
    branches: [ main ]

jobs:
  compliance-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Code
        uses: actions/checkout@v3

      - name: Run ConformAI Compliance Check
        uses: ConformAITech/conformai-action@main
        with:
          # Personal Access Token generated from your ConformAI Profile dashboard
          api-token: ${{ secrets.CONFORMAI_API_TOKEN }}
          
          # Target directory folder or single file to target (default: '.')
          scan-path: '.'
          
          # URL of your private ConformAI SaaS server (default: 'https://conformai.tech')
          api-url: 'https://conformai.tech'
```

---

## 🔑 Configuration & Setup

### 1. Generate your Personal Access Token (PAT)
1. Log in to your **ConformAI Dashboard**.
2. Click the **Compliance Profile** settings icon in the navigation bar.
3. Scroll to the **Personal Access Token (PAT)** card.
4. Click **Generate Token**.
5. **Copy the token immediately** (it will be masked on subsequent page loads).

### 2. Set up the GitHub Secret
1. Go to your repository settings page on GitHub.
2. Select **Settings** > **Secrets and variables** > **Actions** from the sidebar.
3. Click **New repository secret**.
4. Set the name to `CONFORMAI_API_TOKEN` and paste your copied token as the value.

---

## 📥 Inputs

| Input | Description | Required | Default |
| :--- | :--- | :--- | :--- |
| `api-token` | Your ConformAI Personal Access Token (PAT). | **Yes** | N/A |
| `scan-path` | Directory or single file path to run compliance scan. | No | `.` |
| `api-url` | Base URL of your ConformAI dashboard. | No | `https://conformai.tech` |

---

## 📄 License
This repository is licensed under the [MIT License](LICENSE).
