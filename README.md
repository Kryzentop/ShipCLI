<div align="center">
  <img src="./assets/banner.png" alt="ShipCLI banner" width="100%" />
</div>
<p align="center">
  <a href="https://github.com/Kryzentop/ShipCLI/actions/workflows/ci.yml"><img src="https://github.com/Kryzentop/ShipCLI/actions/workflows/ci.yml/badge.svg" alt="ShipCLI CI" /></a>
</p>


# ShipCLI (`ship`)

**Fast, zero-runtime-dependency Git security auditor, Conventional Commit generator, changelog builder, and Pull Request drafter.**

ShipCLI works **100% offline** using deterministic static analysis and heuristics, and optionally upgrades commit generation with any **OpenAI-compatible** API or **local Ollama** endpoint via Node's native `fetch`.

---

## Features

- **Secret & Diff Security Audit (`ship check`)** — Scans staged or working-tree diffs for leaked AWS keys, GitHub PATs, OpenAI/Anthropic keys, Stripe live keys, Slack tokens/webhooks, private key headers, hardcoded passwords/API keys, and high-entropy tokens via **Shannon entropy**, while filtering common placeholders and redacting matches in logs. Also flags `debugger;`, `TODO(nocommit)`, Git merge conflict markers (`<<<<<<<`), sensitive files (`.env`, `.pem`, `.p12`, `.key`), and oversized files.
- **Smart Conventional Commits (`ship commit`)** — Infers conventional type (`feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `ci`, `build`), scope from file paths, and bulleted change summaries offline, with optional `--apply` and `--llm` modes.
- **Keep-a-Changelog Builder (`ship changelog`)** — Parses Git history since the latest tag (or `--from <ref>`) and generates clean Markdown grouped by Breaking Changes, Added, Fixed, Performance, Changed, Documentation, and Maintenance.
- **Structured PR Drafter (`ship pr`)** — Builds a ready-to-paste Pull Request title, summary, changes grouped by area, file diff table, and context-aware verification checklist.
- **Zero Runtime Dependencies** — Built strictly on TypeScript + Node.js `>=20` standard library APIs. Instant startup, tiny footprint, no supply-chain bloat.

---

## Installation

```bash
git clone https://github.com/Kryzentop/ShipCLI.git
cd ShipCLI
npm install
npm run build
npm link
```

Verify installation:

```bash
ship --version
ship --help
```

---

## Quick Start & Terminal Examples

### 1. Audit staged changes before committing

```bash
$ ship check

ShipCLI Security & Quality Audit (staged changes)

  ERROR  .env                  Sensitive environment file '.env' should not be committed  [file/sensitive-file]
  ERROR  src/config.ts:14      AWS Access Key ID detected (AKIA****MPLE)                 [secret/aws-access-key]
  WARN   src/handler.ts:42     Leftover `debugger` statement detected (debugger;)        [debug/debugger-statement]

Summary: 2 error(s) · 1 warning(s) · 3 file(s), 48 line(s) scanned
✖ Blocking issues detected. Resolve errors before committing or shipping.
```

Scan the entire working tree (staged + unstaged + untracked files) or emit machine-readable JSON for CI:

```bash
ship check --all
ship check --all --json
```

`ship check` exits with code **`1`** when any blocking error is found and **`0`** when clean.

---

### 2. Generate (and optionally apply) a Conventional Commit

```bash
$ ship commit

Suggested Conventional Commit [Offline]

feat(scanner): add scanDiff and shannonEntropy

- Add exports: shannonEntropy, redactMatch, scanDiff
- Add src/scanner.ts (+284/-0)

Tip: pass --apply to commit automatically, or --llm to refine with an LLM.
```

Commit staged changes immediately:

```bash
ship commit --apply
```

---

### 3. Build a semantic Markdown changelog

```bash
$ ship changelog --from v1.0.0
```

```markdown
## [Unreleased] - 2026-12-15

_Changes since `v1.0.0`_

### Added

- **scanner**: add Shannon entropy secret detection (`a1b2c3d`)
- **commit**: support local Ollama endpoints (`e4f5a6b`)

### Fixed

- **git**: handle repositories with unborn HEAD (`c7d8e9f`)
```

Prepend the new release section directly into `CHANGELOG.md`:

```bash
ship changelog --from v1.0.0 --version 1.1.0 --write
```

---

### 4. Draft a Pull Request description

```bash
$ ship pr --base main
```

Pipe directly into the GitHub CLI:

```bash
ship pr --base main > /tmp/pr.md
gh pr create --title "$(head -n 1 /tmp/pr.md | sed 's/^# //')" --body-file <(tail -n +3 /tmp/pr.md)
```

---

## Pre-Commit Hook & CI Integration

### Native Git Pre-Commit Hook

Add `.git/hooks/pre-commit`:

```sh
#!/bin/sh
npx ship check
```

Make it executable:

```bash
chmod +x .git/hooks/pre-commit
```

### GitHub Actions CI

```yaml
name: Security & Diff Audit
on: [pull_request]

jobs:
  ship-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci && npm run build
      - run: node dist/cli.js check --all --json
```

---

## Optional LLM Enhancement

`ship commit --llm` sends your staged diff summary to any OpenAI-compatible Chat Completions API or local Ollama instance using Node's native `fetch`.

| Variable | Description | Default |
| --- | --- | --- |
| `SHIP_LLM_URL` | Chat completions endpoint or `/v1` base URL | `http://localhost:11434/v1/chat/completions` |
| `SHIP_LLM_API_KEY` | Bearer API key (not required for local Ollama) | _(unset)_ |
| `SHIP_LLM_MODEL` | Model identifier | `llama3.2` (local) / `gpt-4o-mini` (remote) |

**Local Ollama example:**

```bash
SHIP_LLM_MODEL=qwen2.5-coder:7b ship commit --llm
```

**OpenAI-compatible endpoint example:**

```bash
SHIP_LLM_URL=https://api.openai.com/v1 \
SHIP_LLM_API_KEY=sk-... \
SHIP_LLM_MODEL=gpt-4o-mini \
ship commit --llm --apply
```

---

## Architecture

```text
ShipCLI/
├── src/
│   ├── cli.ts        # Zero-dependency CLI parser, commands & exit-code handling
│   ├── colors.ts     # NO_COLOR/TTY-aware ANSI formatting helper
│   ├── git.ts        # Injection-safe git wrapper (execFileSync)
│   ├── scanner.ts    # Secret regexes, Shannon entropy, debug/conflict & file checks
│   ├── commit.ts     # Heuristic Conventional Commit engine + optional LLM fetch
│   ├── changelog.ts  # Conventional commit parser & Keep-a-Changelog writer
│   ├── pr.ts         # Branch diff & commit summarizer for structured PR drafts
│   └── index.ts      # Public library exports
├── test/
│   └── shipcli.test.mjs  # Unit + real temporary Git repository end-to-end tests
├── package.json
└── tsconfig.json
```

---

## Development

```bash
npm install
npm run typecheck
npm run build
npm test
```

## License

MIT © 2026 Edgar / Kryzentop
