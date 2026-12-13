<p align="center">
  <img src="assets/banner.svg" alt="repo-sentinel — secrets, GitHub Actions and Dockerfile security scanner" width="100%">
</p>

<p align="center">
  <a href="https://github.com/iliyaghobady403-ops/repo-sentinel/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/iliyaghobady403-ops/repo-sentinel/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-zero-brightgreen">
  <img alt="Rules" src="https://img.shields.io/badge/rules-73-orange">
  <img alt="SARIF" src="https://img.shields.io/badge/SARIF-2.1.0-8A2BE2">
  <img alt="pre-commit" src="https://img.shields.io/badge/pre--commit-enabled-FAB040?logo=pre-commit&logoColor=white">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

<h3 align="center">One <code>pip install</code>, zero dependencies, three of the most common ways repos get breached — caught before you push.</h3>

**repo-sentinel** scans your working tree, staged changes or **entire git history** for leaked credentials (55 provider-specific detectors + Shannon-entropy analysis), audits **GitHub Actions workflows** for supply-chain and injection risks (the class of bugs behind the `tj-actions/changed-files` compromise and countless `pull_request_target` "pwn requests"), and hardens **Dockerfiles** — with terminal, JSON, Markdown, HTML and **SARIF 2.1.0** output.

<p align="center"><img src="assets/demo.svg" alt="repo-sentinel scanning an intentionally insecure demo repository" width="100%"></p>


Created by [@qyyur](https://t.me/qyyur).

## Features

| | |
|---|---|
| 🔑 **55 secret detectors** | AWS, GCP, Google, GitHub (classic, fine-grained, OAuth, app), GitLab, OpenAI, Anthropic, Hugging Face, Groq, Replicate, xAI, Stripe, Slack, Discord, Telegram, Twilio, SendGrid, Mailgun, npm, PyPI, Docker Hub, Cloudflare, Supabase, DigitalOcean, Shopify, Square, Notion, Linear, Atlassian, Azure, Vault, Doppler, private keys, JWTs, DB URLs … |
| 🎲 **Entropy engine** | Generic `secret = "…"` assignments are flagged only when Shannon entropy ≥ 3.5 bits/char; placeholders (`changeme`, `your_api_key`, `${VAR}`, AWS `EXAMPLE` keys) are skipped |
| 🕰️ **Git history mode** | `--history` walks every commit on every branch and reports the commit that *introduced* each secret — even if it was deleted later |
| 🪝 **Pre-commit mode** | `--staged` only looks at lines you are about to commit — fast enough for every commit |
| ⚙️ **GitHub Actions audit** | Unpinned third-party actions (tag vs. branch), `pull_request_target` + PR-head checkout, `${{ github.event.* }}` script injection in `run:` *and* `github-script`, `write-all` / missing `permissions`, echoed secrets, self-hosted runners on PRs, `ACTIONS_ALLOW_UNSECURE_COMMANDS` |
| 🐳 **Dockerfile audit** | Root user (final stage aware), `curl \| sh`, `ADD <url>` without checksum, secrets in `ENV`/`ARG`, `:latest` bases, `chmod 777`, `sudo`, disabled TLS verification, `COPY . .` without `.dockerignore` |
| 🙈 **Noise control** | `.reposentinelignore`, `--exclude`, inline `# reposentinel:ignore`, and **baselines** (`--write-baseline` / `--baseline`) with line-move-stable fingerprints |
| 🛡️ **Safe output** | Secrets are always **redacted** (`AKIA…****** (20 chars)`) — reports are safe to share |
| 📤 **Reports** | Colour terminal, JSON, Markdown, standalone dark-mode **HTML**, **SARIF 2.1.0** for GitHub Code Scanning |

## Quick start

~~~bash
pip install git+https://github.com/iliyaghobady403-ops/repo-sentinel.git

repo-sentinel .                      # scan the working tree
repo-sentinel --staged               # only what you're about to commit
repo-sentinel . --history            # every commit, every branch
repo-sentinel . -f html -o report.html
repo-sentinel . -f sarif -o results.sarif --fail-on none
~~~

Try it on a generated, intentionally insecure repository (all credentials are fake and assembled at runtime):

~~~bash
python examples/generate_demo_repo.py /tmp/demo && repo-sentinel /tmp/demo
~~~

## CLI

~~~text
repo-sentinel [paths ...] [--staged | --history [--max-commits N]]
              [-f text|json|markdown|sarif|html] [-o FILE]
              [--fail-on info|low|medium|high|critical|none] [--min-severity SEV]
              [--exclude GLOB]... [--baseline FILE] [--write-baseline FILE]
              [--no-entropy] [--no-color] [--list-rules] [--version]
~~~

Exit codes: `0` clean · `1` findings at/above `--fail-on` (default `high`) · `2` usage / git error.

## GitHub Actions

~~~yaml
name: repo-sentinel
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: iliyaghobady403-ops/repo-sentinel@v1.0.0
        with:
          fail-on: high
          # baseline: .reposentinel-baseline.json
~~~

## pre-commit

~~~yaml
repos:
  - repo: https://github.com/iliyaghobady403-ops/repo-sentinel
    rev: v1.0.0
    hooks:
      - id: repo-sentinel
~~~

## Adopting on an existing repo

~~~bash
repo-sentinel . --write-baseline .reposentinel-baseline.json   # accept today's findings
repo-sentinel . --baseline .reposentinel-baseline.json          # fail only on NEW issues
~~~

`.reposentinelignore` uses familiar glob syntax:

~~~text
# vendored code and fixtures
vendor/
tests/fixtures/*
*.min.js
~~~

## Rules

Run `repo-sentinel --list-rules` for the full catalogue (73 rules).

| Family | IDs | Highlights |
|---|---|---|
| Secrets | `SEC001`–`SEC055`, `SEC100` | Provider-specific formats with low false-positive rates + entropy-gated generic detector |
| GitHub Actions | `GHA001`–`GHA008` | Unpinned actions, pwn-request checkouts, script injection, token permissions, echoed secrets, self-hosted runners |
| Dockerfile | `DKR001`–`DKR009` | Root user, remote script execution, unverified downloads, baked-in secrets, unpinned bases, world-writable files |

## Architecture

~~~text
            ┌──────────── filesystem walk (.reposentinelignore, --exclude, binary/size filters)
 input ─────┼──────────── git diff --cached   (--staged, added lines only)
            └──────────── git log -p --all     (--history, first introducing commit)
                               │
              ┌────────────────┼──────────────────┐
         secrets.py       workflows.py       dockerfile.py
   (55 regex + entropy)  (line-aware YAML)  (stage-aware parser)
              └────────────────┼──────────────────┘
                               ▼
            Finding(rule, severity, file:line, commit, redacted evidence, fingerprint)
                               │  baseline / min-severity filter
                               ▼
              text · json · markdown · html · SARIF 2.1.0   →  exit code
~~~

## Development

~~~bash
pip install -e ".[dev]"
pytest -q
./tools/make_assets.sh   # regenerates assets/demo.svg and assets/sample-report.html from a real scan
~~~

## Security

repo-sentinel is a read-only, defensive tool and never transmits data. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © Abzarino Security

## Creator

Created by [@qyyur](https://t.me/qyyur) · Telegram: https://t.me/qyyur
