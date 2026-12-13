"""GitHub Actions workflow supply-chain and injection checks (no YAML dependency)."""
from __future__ import annotations

import re

from .models import Finding, Rule

RULES = {r.id: r for r in [
    Rule("GHA001", "unpinned-third-party-action", "medium", "github-actions",
         "Third-party action is referenced by a mutable tag or branch instead of a commit SHA",
         "Pin to a full 40-character commit SHA (`uses: owner/action@<sha> # v1.2.3`) and let Dependabot bump it."),
    Rule("GHA002", "pull-request-target-checkout", "critical", "github-actions",
         "`pull_request_target` workflow checks out untrusted pull-request code with a privileged token",
         "Use `pull_request` for untrusted code, or never check out / execute the PR head in `pull_request_target` jobs."),
    Rule("GHA003", "script-injection", "high", "github-actions",
         "Attacker-controlled `${{ github.event.* }}` expression is interpolated directly into a shell script",
         "Pass the value through an environment variable (`env: TITLE: ${{ github.event.issue.title }}`) and quote `\"$TITLE\"` in the script."),
    Rule("GHA004", "excessive-permissions", "high", "github-actions",
         "Workflow token permissions are broader than needed",
         "Declare least-privilege `permissions:` at the top of the workflow (e.g. `contents: read`) and grant writes per job."),
    Rule("GHA005", "secret-echoed", "medium", "github-actions",
         "A secret is printed to the build log",
         "Never echo secrets; pass them via `env` to the tool that needs them."),
    Rule("GHA006", "self-hosted-runner-on-pr", "medium", "github-actions",
         "Self-hosted runner executes code from pull requests",
         "Use GitHub-hosted runners for untrusted PRs or require approval for outside contributors."),
    Rule("GHA007", "unsecure-commands", "high", "github-actions",
         "`ACTIONS_ALLOW_UNSECURE_COMMANDS` re-enables the deprecated, injectable set-env / add-path commands",
         "Remove it and use `$GITHUB_ENV` / `$GITHUB_PATH` files."),
    Rule("GHA008", "pull-request-target-trigger", "medium", "github-actions",
         "`pull_request_target` runs with repository secrets and a write token on forked PRs",
         "Prefer `pull_request`; if you must use `pull_request_target`, keep the job free of untrusted code."),
]}

USES_RX = re.compile(r"^\s*(?:-\s+)?uses:\s*['\"]?([^@\s'\"#]+)@([^\s'\"#]+)")
SHA_RX = re.compile(r"^[0-9a-f]{40}$")
FIRST_PARTY = {"actions", "github"}
BRANCH_REFS = {"main", "master", "develop", "dev", "head", "trunk", "latest", "nightly"}
UNTRUSTED_RX = re.compile(
    r"\$\{\{\s*(github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)"
    r"|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|head_commit\.(?:message|author\.(?:email|name))"
    r"|commits\S*?\.(?:message|author\.(?:email|name))|pages\S*?\.page_name|workflow_run\.(?:head_branch|head_commit\.message|display_title))"
    r"|github\.head_ref)\s*\}\}")
PR_HEAD_RX = re.compile(r"\$\{\{\s*(github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|github\.event\.pull_request\.merge_commit_sha)")
SCRIPT_KEY_RX = re.compile(r"^(\s*)(-\s+)?(run|script)\s*:\s*(.*)$")


def is_workflow(path: str) -> bool:
    p = path.replace("\\", "/").lower()
    return (("/.github/workflows/" in "/" + p) and p.endswith((".yml", ".yaml"))) or p.rsplit("/", 1)[-1] in ("action.yml", "action.yaml")


def _f(rule_id: str, message: str, file: str, line: int, evidence: str, key: str = "") -> Finding:
    r = RULES[rule_id]
    return Finding(rule_id, r.name, r.severity, r.category, message, file, line, evidence.strip()[:120], None, r.remediation, key or evidence.strip())


def script_lines(lines: list[str]):
    """Yield (lineno, text) for every line that is part of a run:/script: value."""
    block_indent = None
    for i, line in enumerate(lines, 1):
        stripped = line.lstrip()
        indent = len(line) - len(stripped)
        if block_indent is not None:
            if not stripped or indent > block_indent:
                yield i, line
                continue
            block_indent = None
        m = SCRIPT_KEY_RX.match(line)
        if m:
            key_indent = len(m.group(1)) + (len(m.group(2)) if m.group(2) else 0)
            value = m.group(4).strip()
            if value[:1] in ("|", ">"):
                block_indent = key_indent
            elif value:
                yield i, value


def scan_workflow(text: str, file: str) -> list[Finding]:
    lines = text.splitlines()
    findings: list[Finding] = []
    jobs_at = next((i for i, ln in enumerate(lines) if re.match(r"^jobs\s*:", ln)), len(lines))
    header = "\n".join(lines[:jobs_at])
    is_prt = bool(re.search(r"\bpull_request_target\b", header))
    on_pr = is_prt or bool(re.search(r"\bpull_request\b", header))

    for i, line in enumerate(lines, 1):
        m = USES_RX.match(line)
        if m:
            action, ref = m.group(1), m.group(2)
            if not action.startswith(("./", "docker://")) and not SHA_RX.match(ref):
                owner = action.split("/")[0].lower()
                if owner not in FIRST_PARTY:
                    if ref.lower() in BRANCH_REFS or not re.search(r"\d", ref):
                        f = _f("GHA001", f"'{action}' follows the moving branch '{ref}' — any push to it runs in your CI", file, i, line)
                        f.severity = "high"
                    else:
                        f = _f("GHA001", f"'{action}@{ref}' is a mutable tag; a compromised tag can run arbitrary code in your CI", file, i, line)
                    findings.append(f)
        if re.search(r"(?i)ACTIONS_ALLOW_UNSECURE_COMMANDS\s*:\s*['\"]?true", line):
            findings.append(_f("GHA007", "unsecure workflow commands are re-enabled", file, i, line))
        if re.match(r"^\s*permissions\s*:\s*write-all\b", line):
            findings.append(_f("GHA004", "'permissions: write-all' grants the token write access to everything", file, i, line))
        if is_prt and re.match(r"^\s*ref\s*:", line) and PR_HEAD_RX.search(line):
            findings.append(_f("GHA002", "pull_request_target job checks out the PR head — untrusted code runs with secrets", file, i, line))
        if on_pr and re.match(r"^\s*runs-on\s*:.*self-hosted", line):
            findings.append(_f("GHA006", "self-hosted runner is reachable from pull-request events", file, i, line))

    for i, line in script_lines(lines):
        for m in UNTRUSTED_RX.finditer(line):
            findings.append(_f("GHA003", f"'{m.group(1)}' is attacker-controlled and expanded inside a script", file, i, line, m.group(1)))
        if re.search(r"(?i)\b(echo|printf|cat)\b.*\$\{\{\s*secrets\.", line):
            findings.append(_f("GHA005", "secret is written to the job log", file, i, line))

    if is_prt and not any(f.rule_id == "GHA002" for f in findings):
        line = next((i for i, ln in enumerate(lines, 1) if "pull_request_target" in ln), 1)
        findings.append(_f("GHA008", "workflow is triggered by pull_request_target", file, line, "pull_request_target"))
    if lines and not is_workflow_action(file) and not re.search(r"(?m)^permissions\s*:", text):
        f = _f("GHA004", "no top-level 'permissions:' block — the GITHUB_TOKEN gets the repository default (often read/write)", file, 1, "permissions: <missing>")
        f.severity = "low"
        findings.append(f)
    return findings


def is_workflow_action(file: str) -> bool:
    return file.replace("\\", "/").rsplit("/", 1)[-1].lower() in ("action.yml", "action.yaml")
