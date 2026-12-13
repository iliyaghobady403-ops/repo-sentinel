"""Filesystem + git scanning orchestration."""
from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from . import dockerfile, secrets, workflows
from .models import SEVERITY_RANK, Finding, Rule

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build",
             ".next", ".nuxt", "coverage", ".terraform", "vendor", ".idea", ".gradle", "target"}
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".jar",
              ".class", ".so", ".dll", ".exe", ".dylib", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".mov", ".wasm", ".pyc"}
MAX_BYTES = 2_000_000
IGNORE_FILE = ".reposentinelignore"

ALL_RULES: dict[str, Rule] = {**secrets.RULES, **workflows.RULES, **dockerfile.RULES}


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    mode: str = "filesystem"
    suppressed: int = 0


class IgnoreRules:
    def __init__(self, patterns=()):
        self.patterns = [p.strip() for p in patterns if p.strip() and not p.strip().startswith("#")]

    @classmethod
    def load(cls, root: Path, extra=()):
        pats = list(extra)
        f = root / IGNORE_FILE
        if f.is_file():
            pats += f.read_text(encoding="utf-8", errors="replace").splitlines()
        return cls(pats)

    def ignored(self, rel: str) -> bool:
        rel = rel.replace("\\", "/")
        for pat in self.patterns:
            p = pat.lstrip("/")
            if p.endswith("/"):
                p = p.rstrip("/")
                if rel == p or rel.startswith(p + "/") or fnmatch.fnmatch(rel, p + "/*") or ("/" + p + "/") in ("/" + rel):
                    return True
            elif fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(os.path.basename(rel), p) or fnmatch.fnmatch(rel, p + "/*"):
                return True
        return False


def load_baseline(path: str | None) -> set[str]:
    if not path or not os.path.exists(path):
        return set()
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return set(data.get("fingerprints", []))


def write_baseline(path: str, result: ScanResult) -> None:
    from . import __version__
    Path(path).write_text(json.dumps({"tool": "repo-sentinel", "version": __version__,
                                      "fingerprints": sorted({f.fingerprint for f in result.findings})}, indent=2) + "\n")


def _is_binary(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXT:
        return True
    try:
        with path.open("rb") as fh:
            return b"\0" in fh.read(8192)
    except OSError:
        return True


def scan_content(text: str, rel: str, *, entropy: bool = True, directory: str | None = None) -> list[Finding]:
    findings = secrets.scan_text(text, rel, entropy=entropy)
    if workflows.is_workflow(rel):
        findings += workflows.scan_workflow(text, rel)
    if dockerfile.is_dockerfile(rel):
        findings += dockerfile.scan_dockerfile(text, rel, directory)
    lines = text.splitlines()
    return [f for f in findings if not (0 < f.line <= len(lines) and secrets.INLINE_ALLOW_RX.search(lines[f.line - 1]))]


def iter_files(root: Path, ignore: IgnoreRules):
    if root.is_file():
        yield root, root.name
        return
    for dirpath, dirs, files in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace("\\", "/")
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not ignore.ignored(rel_dir + d + "/"))
        for name in sorted(files):
            rel = rel_dir + name
            if name == IGNORE_FILE or ignore.ignored(rel):
                continue
            yield Path(dirpath) / name, rel


def _finish(result: ScanResult, *, baseline: set[str], min_severity: str) -> ScanResult:
    seen, kept = set(), []
    for f in result.findings:
        key = (f.fingerprint, f.line, f.commit)
        if key in seen:
            continue
        seen.add(key)
        if f.fingerprint in baseline:
            result.suppressed += 1
            continue
        if SEVERITY_RANK[f.severity] >= SEVERITY_RANK[min_severity]:
            kept.append(f)
    kept.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id))
    result.findings = kept
    return result


def scan_paths(paths, *, excludes=(), entropy=True, baseline=frozenset(), min_severity="info") -> ScanResult:
    result = ScanResult()
    for raw in paths:
        root = Path(raw)
        ignore = IgnoreRules.load(root if root.is_dir() else root.parent, excludes)
        for path, rel in iter_files(root, ignore):
            try:
                if path.stat().st_size > MAX_BYTES or _is_binary(path):
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            display = rel if len(paths) == 1 else (Path(raw) / rel).as_posix() if root.is_dir() else str(root)
            result.files_scanned += 1
            result.findings += scan_content(text, display, entropy=entropy, directory=str(path.parent))
    return _finish(result, baseline=set(baseline), min_severity=min_severity)


# ----------------------------------------------------------------------------- git

def _git(args: list[str], cwd: str) -> str:
    proc = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git {' '.join(args)} failed")
    return proc.stdout


HUNK_RX = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def parse_added_lines(diff: str):
    """Yield (commit, file, lineno, text) for every added line in a unified diff (optionally git-log -p output)."""
    commit, file, lineno = None, None, 0
    for line in diff.splitlines():
        if line.startswith("commit:"):
            commit = line.split(":", 1)[1].strip()[:12]
            continue
        if line.startswith("+++ "):
            target = line[4:].strip()
            file = None if target == "/dev/null" else (target[2:] if target.startswith("b/") else target)
            continue
        m = HUNK_RX.match(line)
        if m:
            lineno = int(m.group(1))
            continue
        if file is None or line.startswith("--- "):
            continue
        if line.startswith("+"):
            yield commit, file, lineno, line[1:]
            lineno += 1
        elif line.startswith(" "):
            lineno += 1


def scan_staged(repo: str = ".", *, excludes=(), entropy=True, baseline=frozenset(), min_severity="info") -> ScanResult:
    result = ScanResult(mode="staged")
    ignore = IgnoreRules.load(Path(repo), excludes)
    diff = _git(["diff", "--cached", "--no-color", "--no-ext-diff", "-U0", "--diff-filter=ACMR"], repo)
    files = set()
    for _, file, lineno, text in parse_added_lines(diff):
        if ignore.ignored(file):
            continue
        files.add(file)
        result.findings += secrets.scan_line(text, file, lineno, entropy=entropy)
    for file in sorted(files):
        if workflows.is_workflow(file) or dockerfile.is_dockerfile(file):
            content = _git(["show", f":{file}"], repo)
            extra = scan_content(content, file, entropy=entropy, directory=str(Path(repo, file).parent))
            result.findings += [f for f in extra if f.category != "secret"]
    result.files_scanned = len(files)
    return _finish(result, baseline=set(baseline), min_severity=min_severity)


def scan_history(repo: str = ".", *, excludes=(), entropy=True, baseline=frozenset(), min_severity="info",
                 max_commits: int | None = None) -> ScanResult:
    result = ScanResult(mode="history")
    ignore = IgnoreRules.load(Path(repo), excludes)
    args = ["log", "-p", "--all", "--no-color", "--no-ext-diff", "-U0", "--format=commit:%H"]
    if max_commits:
        args.insert(1, f"-n{max_commits}")
    log = _git(args, repo)
    first_seen: dict[tuple[str, str], Finding] = {}
    files = set()
    for commit, file, lineno, text in parse_added_lines(log):
        if ignore.ignored(file):
            continue
        files.add(file)
        for f in secrets.scan_line(text, file, lineno, entropy=entropy, commit=commit):
            first_seen[(f.rule_id, f.match_key)] = f  # log is newest-first, keep the oldest introduction
    result.findings = list(first_seen.values())
    result.files_scanned = len(files)
    return _finish(result, baseline=set(baseline), min_severity=min_severity)
