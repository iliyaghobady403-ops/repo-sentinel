from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .models import SEVERITIES
from .reporters import RENDERERS, failing, render_text
from .scanner import ALL_RULES, load_baseline, scan_history, scan_paths, scan_staged, write_baseline


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="repo-sentinel",
                                description="Find leaked secrets, risky GitHub Actions and insecure Dockerfiles — zero dependencies.")
    p.add_argument("paths", nargs="*", help="files or directories to scan (default: .)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true", help="scan only staged changes (pre-commit mode)")
    mode.add_argument("--history", action="store_true", help="scan every commit in git history for secrets")
    p.add_argument("--max-commits", type=int, help="limit --history to the N most recent commits")
    p.add_argument("-f", "--format", choices=["text", "json", "markdown", "sarif", "html"], default="text")
    p.add_argument("-o", "--output", help="write the report to a file")
    p.add_argument("--fail-on", choices=SEVERITIES + ["none"], default="high", help="exit 1 at/above this severity (default: high)")
    p.add_argument("--min-severity", choices=SEVERITIES, default="info")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="ignore matching paths (repeatable)")
    p.add_argument("--baseline", help="JSON baseline of accepted findings to suppress")
    p.add_argument("--write-baseline", metavar="FILE", help="write current findings as a baseline and exit 0")
    p.add_argument("--no-entropy", action="store_true", help="disable the generic high-entropy detector")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--version", action="version", version=f"repo-sentinel {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        sys.stdout.reconfigure(errors="replace")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass
    if args.list_rules:
        for r in ALL_RULES.values():
            print(f"{r.id}  {r.severity:<8}  {r.category:<14}  {r.name}")
        return 0
    common = dict(excludes=args.exclude, entropy=not args.no_entropy, baseline=load_baseline(args.baseline), min_severity=args.min_severity)
    try:
        if args.staged or args.history:
            repo = args.paths[0] if args.paths else "."
            result = scan_staged(repo, **common) if args.staged else scan_history(repo, max_commits=args.max_commits, **common)
        else:
            paths = args.paths or ["."]
            missing = [p for p in paths if not Path(p).exists()]
            if missing:
                print(f"repo-sentinel: path not found: {', '.join(missing)}", file=sys.stderr)
                return 2
            result = scan_paths(paths, **common)
    except RuntimeError as exc:
        print(f"repo-sentinel: {exc}", file=sys.stderr)
        return 2
    if args.write_baseline:
        write_baseline(args.write_baseline, result)
        print(f"repo-sentinel: baseline with {len(result.findings)} finding(s) written to {args.write_baseline}", file=sys.stderr)
        return 0
    if args.format == "text":
        force = bool(os.environ.get("FORCE_COLOR"))
        color = not args.no_color and not args.output and (force or (sys.stdout.isatty() and not os.environ.get("NO_COLOR")))
        report = render_text(result, ALL_RULES, color=color, fail_on=args.fail_on)
    else:
        report = RENDERERS[args.format](result, ALL_RULES)
    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
        print(f"repo-sentinel: {len(result.findings)} finding(s) written to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(report)
    return 1 if failing(result, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
