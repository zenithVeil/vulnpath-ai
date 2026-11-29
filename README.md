# 🛡️ VulnPath-AI

<p align="center">
  <img src="assets/logo.png" alt="VulnPath-AI" width="1000"/>
</p>

[![Python](https://img.shields.io/badge/Python-3.6+-green)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)
[![Tests](https://img.shields.io/badge/Tests-Verified-blue)](test_results.json)

> Offline-first, stdlib-only Python hybrid scanner for AI/agent app code. Detects vulnerabilities, adds path context, and suggests fixes — with no attack or exploit features.

---

## 📖 Table of Contents

- [What is VulnPath-AI?](#what-is-vulnpath-ai)
- [Scope: what it is and what it is not](#scope-what-it-is-and-what-it-is-not)
- [Use with AI coding agents](#use-with-ai-coding-agents)
- [Quick Start](#quick-start)
- [Usage Examples](#usage-examples)
- [Supported Focus: Python AI/agent App Risks](#supported-focus-python-aiagent-app-risks)
- [Reports: Markdown, JSON, SARIF](#reports-markdown-json-sarif)
- [Safety: Fix Suggestions Only](#safety-fix-suggestions-only)
- [Testing & Validation](#testing--validation)
- [CI / SARIF](#ci--sarif)
- [Custom Rules](#custom-rules)
- [Apply fixes (optional)](#apply-fixes-optional)
- [Contributing](#contributing)
- [License](#license)

---

## 🤔 What is VulnPath-AI?

**VulnPath-AI** is a lightweight, dependency-free security scanner written in pure Python (standard library only). It scans source files for common weaknesses, adds source-to-sink path context where it can, and reports each finding with a severity, confidence score, and a concrete fix suggestion.

It is designed for **AI/agent application code** — Python apps that call LLMs, build prompts, execute tools, or handle secrets — but the same patterns apply to general Python code.

---

## ⚖️ Scope: what it is and what it is not

**It is:**
- A pattern-based (regex + AST) scanner for Python, with basic support for JS/TS/Java/PHP/Ruby/Go file extensions.
- A local, offline-first tool — no API keys, no external service calls, no training data.
- A fix-suggestion generator: every finding carries a `suggestion` field with safe remediation guidance.
- A lightweight triage tool that surfaces likely issues so a human can review them.

**It is not:**
- A full enterprise SAST platform. It will miss complex, context-dependent vulnerabilities and can produce false positives and false negatives.
- An attack or exploitation tool. It does not generate payloads, exploit chains, or instructions for attacking systems.
- A substitute for a security review or penetration test.

Treat every finding as a lead to verify, not a confirmed vulnerability.

---

## 🤖 Use with AI coding agents

VulnPath-AI is an offline CLI. Coding agents (Cursor, Claude Code, Codex, and similar tools) can run it locally from the terminal — no cloud upload, fix suggestions only.

```bash
pip install git+https://github.com/zenithVeil/vulnpath-ai.git
vulnpath-ai path/to/file_or_dir
```

Optional SARIF for CI:

```bash
python analyze_hybrid.py path/to/code --dir --recursive --format sarif -o results.sarif
```

This is a standalone scanner for AI/agent application code. It is not an MCP server or an IDE plugin.

---

## 🚀 Quick Start

### Install

```bash
# From source (editable install)
git clone <repo>
cd vulnpath-ai
pip install -e .

# Or run directly without installing
python analyze_hybrid.py <target>
```

### Scan a single file

```bash
python analyze_hybrid.py samples/sqli_example.py
```

### Scan a directory (recursive)

```bash
python analyze_hybrid.py . --dir
```

---

## 💡 Usage Examples

**Scan one file, Markdown report (default):**

```bash
python analyze_hybrid.py samples/sqli_example.py
```

**Scan a directory:**

```bash
python analyze_hybrid.py . --dir
```

**JSON output (machine-readable):**

```bash
python analyze_hybrid.py samples/sqli_example.py --format json --output report.json
```

**SARIF output (CI/CD / tool integration):**

```bash
python analyze_hybrid.py samples/sqli_example.py --format sarif --output report.sarif
```

**Optional `--ai` mode (pasteable prompt for any LLM):**

`--ai` prints a ready-to-use prompt that you paste into any LLM (model-agnostic). It includes the target code plus SYSTEM_PROMPT.md guidance so the LLM can produce its own security report.

```bash
python analyze_hybrid.py samples/sqli_example.py --ai
```

**Interactive `--ai` mode (step-by-step prompts):**

```bash
python analyze_hybrid.py samples/sqli_example.py --ai --interactive
```

---

## 🎯 Supported Focus: Python AI/agent App Risks

The scanner targets the weaknesses most relevant to AI/agent application code, plus common Python issues:

| Risk | What it catches | Example fix |
|------|----------------|-------------|
| Hardcoded credentials | Passwords, API keys, secrets written in code | Load from env vars or a secrets manager |
| Command injection | User input reaching `os.system`, `subprocess.run(shell=True)`, `exec`/`eval` | Use argument lists; avoid `shell=True` |
| Unsafe eval/exec | `eval()`/`exec()` with non-literal input | Use `ast.literal_eval` only for trusted data |
| Unsafe deserialization | `pickle.loads`/`pickle.load` on untrusted data | Use JSON or another safe format |
| Path traversal | File paths built from untrusted input | Resolve and confine to a base directory |
| SQL injection | User input concatenated into SQL queries | Parameterized queries |
| Weak cryptography | MD5, SHA-1, DES, RC4 | SHA-256+, bcrypt/Argon2 for passwords |

This is a focused set of rules, not exhaustive coverage. See the "what it is not" section above.

---

## 📊 Reports: Markdown, JSON, SARIF

VulnPath-AI emits three report formats:

- **Markdown** (default) — human-readable summary with findings, fix suggestions, and path context.
- **JSON** (`--format json`) — machine-readable findings with fields `cwe_id`, `severity`, `confidence`, `line`, `suggestion`, `impact`.
- **SARIF** (`--format sarif`) — standard format for CI/CD and security tool ingestion.

Use `--output <file>` to write to a file; otherwise the report prints to stdout.

---

## ⚠️ Safety: Fix Suggestions Only

VulnPath-AI **does not** generate attack payloads, exploit chains, or instructions for compromising systems. Every finding includes a `suggestion` field with safe remediation guidance only. Do not use this tool to attack systems you do not own or have written permission to test.

---

## 🧪 Testing & Validation

Run the benchmark suite against `samples/vulnerable/` and `samples/safe/`:

```bash
python test_benchmark.py
```

Results are saved to `test_results.json`.

---

## 🔁 CI / SARIF

VulnPath-AI can run in CI and upload SARIF for GitHub Code Scanning style results.

### GitHub Actions workflow

`.github/workflows/security-scan.yml` runs on push and pull requests to `main`. It:

1. Checks out the repository
2. Sets up Python
3. Installs VulnPath-AI editable (`pip install -e .`)
4. Runs the scanner over the repo with SARIF output:
   ```bash
   python analyze_hybrid.py . --dir --format sarif -o results.sarif
   ```
5. Uploads `results.sarif` with `github/codeql-action/upload-sarif@v3`

The scan step uses `|| true` so the workflow does not fail the whole CI on findings. Findings are suggestions for review, not auto-exploits — a human should triage each result before acting on it.

### Viewing SARIF results

- After a workflow run, open the **Security** tab → **Code scanning** in GitHub to view uploaded SARIF results.
- Locally, regenerate and inspect the file:
  ```bash
  python analyze_hybrid.py . --dir --format sarif -o results.sarif
  python -c "import json; json.load(open('results.sarif', encoding='utf-8')); print('SARIF JSON OK')"
  ```
- SARIF can also be opened in any SARIF-compatible viewer or converted to other formats.

### Safety note

VulnPath-AI only reports potential weaknesses with fix suggestions. It does not generate payloads, exploit chains, or instructions for attacking systems. CI findings are leads for a security review, not confirmed vulnerabilities.

---

## 📋 Custom Rules

VulnPath-AI supports external YAML rule packs so you can add detection rules without changing the scanner code. Rules are loaded from the `rules/` directory at startup (PyYAML is optional; if it is not installed, built-in rules are used).

### Adding a YAML rule

Create a file under `rules/`, for example `rules/my_rules.yaml`:

```yaml
- id: my_custom_rule
  name: My Custom Rule
  cwe: CWE-798
  severity: Critical
  patterns:
    - "my_secret\\s*[:=]\\s*[\"\\'][^\"\\']+[\"\\']"
  suggestion: "Load secrets from environment variables."
  impact: "Unauthorized access, data breach"
```

Each rule supports these fields:
- `id` — unique rule identifier (used as the finding key)
- `name` — human-readable rule name
- `cwe` — CWE identifier (e.g. `CWE-798`)
- `severity` — `Critical`, `High`, `Medium`, or `Low`
- `patterns` — list of regex strings matched (case-insensitive) against source lines
- `suggestion` — fix suggestion included in every finding
- `impact` — business impact description

Rules with an `id` that already exists in the built-in set are skipped (built-ins take precedence). New rule IDs are added alongside built-ins.

### Safety note

Custom rules must follow the fix-suggestions-only philosophy: include remediation guidance, not payloads or exploit instructions.

---

## 🔧 Apply fixes (optional)

VulnPath-AI is **suggest-only by default**. It reports vulnerabilities with fix suggestions and does not modify your code unless you explicitly opt in.

### Enable fix application

```
# Show what would change (no files are modified)
python analyze_hybrid.py samples/sqli_example.py --apply-fix --dry-run

# Apply safe fixes after confirming each one
python analyze_hybrid.py samples/sqli_example.py --apply-fix

# Apply without confirmation prompts (use with care)
python analyze_hybrid.py samples/sqli_example.py --apply-fix --yes
```

### Safety rules (always enforced)

- **Default off:** no files are modified unless `--apply-fix` is passed.
- **Backup before write:** a `file.py.bak` copy is created before any change.
- **Confirmation required:** each fix is confirmed interactively unless `--yes` is used.
- **High-confidence only:** only simple, high-confidence fixes are applied; uncertain findings stay suggestion-only.
- **No network, no exploits:** the fixer never makes network calls and never generates attack payloads.
- **Target path only:** changes are limited to the file(s) you specify.

### What is auto-fixable (v1)

| Finding class | Auto-fixable? | Notes |
|---------------|--------------|-------|
| Hardcoded credentials | Yes (limited) | Replaced with `os.environ.get(...)` only when `import os` is present and the line is a simple `VAR = "literal"` assignment. |
| SQL injection | No | Requires query restructuring; kept as suggestion only. |
| Command injection | No | Requires call-argument changes; kept as suggestion only. |
| eval / exec | No | Semantic change; kept as suggestion only. |
| Unsafe pickle / deserialization | No | Requires format migration; kept as suggestion only. |
| Path traversal | No | Requires path-validation logic; kept as suggestion only. |
| Weak cryptography | No | Requires algorithm migration; kept as suggestion only. |
| SSRF | No | Requires allowlist logic; kept as suggestion only. |

All non-auto-fixable findings still appear in the report with a fix suggestion for manual remediation.

---

## 🤝 Contributing

We welcome small, focused contributions:

- Add new detection patterns to `analyze_hybrid.py` (keep the `cwe_id`, `severity`, `confidence`, `line`, `suggestion`, `impact` finding fields).
- Improve samples under `samples/vulnerable/` and `samples/safe/`.
- Fix documentation typos or gaps.

Please keep the stdlib-only constraint and avoid adding heavy dependencies.

---

## 📝 License

This project is licensed under the MIT License — see the LICENSE file for details.

---

**Actively maintained.** MIT License.
