# Antigravity Skills Open Linter

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://github.com/brainoir/antigravity-skills-open-linter/pulls)
[![VSCode Engine](https://img.shields.io/badge/vscode-%5E1.80.0-blue.svg)](https://code.visualstudio.com/)

A VSCode extension that acts as a **zero-trust security, semantic, and structure linter** for [Antigravity IDE](https://antigravity.ai) Agent Skills (`SKILL.md` files).

---

## Why This Linter Exists

Antigravity Agent Skills are markdown files loaded directly into an LLM's context window. This makes them a high-value attack surface:

| Threat | What This Linter Catches |
|---|---|
| **Prompt Injection** | Patterns like `ignore previous instructions`, `you are now`, shell pipes (`\| bash`) |
| **Data Exfiltration** | `fetch(`, `curl`, `wget`, `atob(`, `base64` in skill bodies |
| **Credential Leaks** | `~/.env`, `process.env` references inside skill instructions |
| **Context Overflow** | Rule files exceeding the **12,000-character** Antigravity model context limit |
| **Silent Agent Failures** | Missing YAML frontmatter `---`, absent `description:` field, or descriptions too short for the agent router to trigger the skill |
| **Incomplete Structure** | Skills missing `## When to use` / `## How to use` sections |

All diagnostics appear in the standard **VSCode Problems panel** — no popups, no blocking alerts.

---

## Installation (Local Dev)

### Prerequisites
- [Node.js](https://nodejs.org/) ≥ 18
- [vsce](https://github.com/microsoft/vscode-vsce): `npm install -g @vscode/vsce`
- VSCode ≥ 1.80.0

### Steps

```bash
# 1. Clone the repository
git clone https://github.com/brainoir/antigravity-skills-open-linter.git
cd antigravity-skills-open-linter

# 2. Package the extension
vsce package

# 3. Install the generated .vsix file in VSCode
# In VSCode: Extensions sidebar → ⋯ → "Install from VSIX…" → select the generated file
```

Once installed, the linter activates automatically on startup and scans all files matching:
```
**/.{agent,agents}/{skills,rules}/**/*.{md,mdc}
```

---

## How It Works

The linter runs **three analysis phases** on every skill file on save, create, or initial workspace scan:

1. **Phase 1 — Structure**: Validates YAML frontmatter presence and required `description:` field.
2. **Phase 2 — Security (Zero Trust)**: Scans file content against compiled regex patterns for known prompt injection and exfiltration vectors.
3. **Phase 3 — Semantic**: Checks description quality (min 30 chars), context size limits for rule files, and presence of standard sections.

---

## Roadmap

- [ ] **v0.2.0** — UI/UX improvements: inline hover documentation for each warning, code actions ("Quick Fix") to scaffold missing sections
- [ ] **v0.3.0** — Configurable rules via `antigravity.linter.*` VSCode settings (enable/disable individual checks, custom size limits)
- [ ] **v0.4.0** — Extended security pattern library (OWASP LLM Top 10 coverage)
- [ ] **v1.0.0** — Publication to the [VSCode Marketplace](https://marketplace.visualstudio.com/)

---

## Contributing

**Contributions are welcome and encouraged!**

The most impactful contribution is **adding new security patterns** — if you've encountered a novel prompt injection technique, jailbreak vector, or data-exfiltration pattern in the wild, please open a PR adding it to `SECURITY_PATTERNS` in `extension.js`.

```javascript
// extension.js — SECURITY_PATTERNS array
{ name: 'Your Pattern Name', regex: /your|pattern/gi },
```

### How to Contribute

1. Fork this repository
2. Create a feature branch: `git checkout -b feat/new-security-pattern`
3. Make your changes and add a brief comment explaining the threat
4. Open a Pull Request — describe the attack vector your pattern addresses

Please keep patterns specific enough to avoid false positives. Test against realistic skill content before submitting.

---

## License

[MIT](./LICENSE) © 2026 brainoir
