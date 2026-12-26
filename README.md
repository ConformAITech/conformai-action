# ConformAI Compliance Quality Gate (`v5.2` Native Rust Engine)

Run deterministic, zero-code-egress statutory compliance checks (**EU AI Act**, **GDPR**, **ISO/IEC 27001**, **DORA**, **NIS2**, **PCI-DSS**, **CycloneDX 1.5 SBOM**, **IaC/Kubernetes/CI**, and **Deontic Policy Tensors**) directly inside your GitHub Actions runners.

Version **2.0** replaces the legacy Python script with the hardened, stripped, native Rust `conformai` binary (~5 ms cold startup, parallel multi-core Tree-sitter AST & Deontic Tensor scanning, **zero** Python or Ruby runtime required).

Every downloaded binary archive is verified fail-closed against `SHA256SUMS` and **Sigstore Cosign** OIDC signatures before execution.

---

## Quick Start (Zero-Egress Offline Mode)

Add `.github/workflows/conformai.yml` to your repository:

```yaml
name: ConformAI Compliance Gate

on:
  pull_request:
    branches: [ main, master ]

permissions:
  contents: read
  security-events: write

jobs:
  compliance-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Run ConformAI Compliance Gate
        uses: ConformAITech/conformai-action@v5.2.2
        with:
          version: "v5.2.2"
          path: "."
          diff-base: "origin/main"
          format: "sarif"
          output: "conformai.sarif"
          fail-on: "critical"
          strict-policy: "true"

      - name: Upload SARIF to GitHub Security Tab
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: conformai.sarif
```

---

## Optional ConformAI SaaS Synchronization

To pull tenant custom policy rules, approved sub-processor lists, policy parameters, and post PR scorecards to your ConformAI dashboard, provide `api-token` (your source code never leaves the runner):

```yaml
      - name: Run ConformAI Compliance Gate (SaaS Sync)
        uses: ConformAITech/conformai-action@v2
        with:
          api-token: ${{ secrets.CONFORMAI_API_TOKEN }}
          api-url: "https://conformai.tech"
          path: "."
          frameworks: "eu_ai_act,gdpr,iso_27001"
          sbom: "conformai.cdx.json"
```

---

## Repository Configuration (`.conformai.yml`)

Customize exclusions, frameworks, and context-filter guards per repository via `.conformai.yml` (or lock out repo-level relaxations in protected CI gates with `strict-policy: "true"`):

```yaml
frameworks:
  - eu_ai_act
  - gdpr
  - iso_27001
fail_on: critical
excludes:
  - "vendor/**"
  - "fixtures/**"
context_filter:
  enabled: true
```

---

## Inputs

| Input | Description | Required | Default |
| :--- | :--- | :--- | :--- |
| `version` | Signed ConformAI native engine release tag. | No | `v5.2.2` |
| `path` | Target repository directory or file to scan. | No | `.` |
| `scan-path` | Legacy v1 alias for `path`. | No | `""` |
| `fail-on` | Exit-1 severity threshold (`critical`, `high`, `warning`, `medium`, `low`, `none`). | No | `critical` |
| `format` | Output format (`table`, `json`, `markdown`, `sarif`). | No | `table` |
| `output` | Optional output file path for the rendered report. | No | `""` |
| `diff-base` | Git ref (e.g. `origin/main`) to scope findings to changed PR lines. | No | `""` |
| `frameworks` | Comma-separated framework filter (`eu_ai_act,gdpr,iso_27001,dora,pci_dss`). | No | `""` |
| `baseline` | Path to baseline JSON file suppressing fingerprinted legacy debt. | No | `""` |
| `sbom` | Output path for CycloneDX 1.5 SBOM JSON. | No | `""` |
| `check-cves` | Opt-in OSV.dev CVE lookup for lockfile dependencies (`true`/`false`). | No | `false` |
| `prohibited-licenses` | Comma-separated banned dependency licenses (e.g. `AGPL-3.0,GPL-3.0`). | No | `""` |
| `policy-tensor` | Optional `.cftensor` JSON policy signature artifact. | No | `""` |
| `verify-tensor-pubkey` | Optional Base64 Ed25519 verifying key for `policy-tensor`. | No | `""` |
| `strict-policy` | Lock out repo-level `.conformai.yml` `context_filter` relaxations. | No | `false` |
| `github-annotations` | Emit GitHub Actions `::error` / `::warning` annotations. | No | `true` |
| `offline` | Strict offline mode (`true`, `false`, or `auto`). | No | `auto` |
| `verify-cosign` | Verify Sigstore Cosign OIDC bundle before execution (`true`/`false`). | No | `true` |
| `release-base-url` | Base URL hosting signed release binaries and `SHA256SUMS`. | No | `https://github.com/ConformAITech/conformai-action/releases/download` |
| `api-token` | Optional ConformAI CI API token (no longer required for offline scans). | No | `""` |
| `api-url` | ConformAI SaaS API base URL (used only when `api-token` is set). | No | `https://conformai.tech` |

---

## Security & Supply-Chain Verification

- **SHA-256 Integrity:** Every downloaded platform archive (`linux-x86_64`, `linux-aarch64`, `darwin-arm64`, `darwin-x86_64`, `windows-x86_64`) is verified against `SHA256SUMS` prior to extraction.
- **Sigstore Cosign (OIDC Keyless):** When `verify-cosign: "true"` (default), the action verifies the archive against the official ConformAI release workflow certificate identity.
- **Zero Code Egress:** By default (`offline: "auto"` without `api-token` or `check-cves`), the binary executes in strict `--offline` mode with zero outbound network requests.

---

## License

This action wrapper is licensed under the MIT License. The compiled `conformai` native binaries distributed via Releases are licensed under the ConformAI Proprietary Binary EULA bundled inside each archive.
