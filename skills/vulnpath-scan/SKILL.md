---
name: vulnpath-scan
description: Run the local VulnPath-AI scanner on source code and report fix suggestions only. Use when reviewing AI/agent app code, tool handlers, or Python files for hardcoded secrets, command injection, eval/exec, unsafe deserialization, path escape, SQL injection, or SSRF-style fetches.
---

# VulnPath-AI scan

Offline scanner. It does not upload code, call an API, or generate attack steps.

## When to use

Use this when the user asks to check security of local code, especially agent tools that run shell commands, fetch URLs, read files, or store secrets.

Do not use it to exploit a system, write a payload, or change files unless the user explicitly asks to apply a fix.

## Install once

From the VulnPath-AI repo:

```bash
pip install -e .
