from __future__ import annotations

import html
import json

from . import HOMEPAGE, TOOL_NAME, __version__
from .models import SEVERITIES, SEVERITY_RANK

RESET = "\033[0m"
STYLE = {"critical": "\033[1;97;41m", "high": "\033[1;91m", "medium": "\033[1;93m", "low": "\033[1;96m", "info": "\033[2m",
         "dim": "\033[2m", "bold": "\033[1m", "ok": "\033[1;92m", "brand": "\033[1;94m", "path": "\033[94m", "cat": "\033[95m"}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def counts(result) -> dict[str, int]:
    c = {s: 0 for s in SEVERITIES}
    for f in result.findings:
        c[f.severity] += 1
    return c


def failing(result, fail_on: str) -> list:
    if fail_on == "none":
        return []
    return [f for f in result.findings if SEVERITY_RANK[f.severity] >= SEVERITY_RANK[fail_on]]


def render_text(result, rules, color=True, fail_on="high") -> str:
    def c(style, s):
        return f"{STYLE[style]}{s}{RESET}" if color else s

    out = [c("brand", "◆ repo-sentinel") + c("dim", f" v{__version__}  ·  secrets · GitHub Actions · Dockerfiles"),
           c("dim", f"  mode: {result.mode} · scanned {result.files_scanned} file(s)" +
             (f" · {result.suppressed} suppressed by baseline" if result.suppressed else "")), ""]
    if not result.findings:
        out.append(c("ok", "✔ No issues found."))
        return "\n".join(out) + "\n"
    for f in result.findings:
        badge = c(f.severity, f" {f.severity.upper():<8} ")
        loc = c("path", f"{f.file}:{f.line}") + (c("dim", f" @ {f.commit}") if f.commit else "")
        out.append(f"{badge} {c('bold', f.rule_id)} {c('cat', f'{f.category:<14}')} {loc}")
        out.append(f"           {f.message}" + (c("dim", f"  → {f.evidence}") if f.evidence else ""))
    out += ["", c("bold", "How to fix")]
    groups: dict[str, list[str]] = {}
    for rid in sorted({f.rule_id for f in result.findings}):
        groups.setdefault(rules[rid].remediation, []).append(rid)
    for text, rids in groups.items():
        label = rids[0] if len(rids) == 1 else f"{rids[0][:3]}×{len(rids)}"
        out.append(f"  {c('bold', f'{label:<6}')}  {text.replace(chr(96), '')}" + (c("dim", f"  ({', '.join(rids)})") if len(rids) > 1 else ""))
    n = counts(result)
    out += ["", c("bold", f"{len(result.findings)} finding(s): ") + c("dim", " · ").join(c(s, f"{n[s]} {s}") for s in reversed(SEVERITIES) if n[s])]
    bad = failing(result, fail_on)
    out.append(c("high", f"✖ {len(bad)} finding(s) at or above '{fail_on}' — failing the check") if bad else c("ok", f"✔ nothing at or above '{fail_on}'"))
    return "\n".join(out) + "\n"


def render_json(result, rules=None) -> str:
    return json.dumps({"tool": TOOL_NAME, "version": __version__, "mode": result.mode,
                       "summary": {"files_scanned": result.files_scanned, "total": len(result.findings),
                                   "suppressed": result.suppressed, "by_severity": counts(result)},
                       "findings": [f.to_dict() for f in result.findings]}, indent=2) + "\n"


def render_markdown(result, rules) -> str:
    n = counts(result)
    lines = [f"# {TOOL_NAME} report", "", f"**{len(result.findings)}** finding(s) in {result.files_scanned} file(s): " +
             (", ".join(f"{n[s]} {s}" for s in reversed(SEVERITIES) if n[s]) or "none"), ""]
    if result.findings:
        lines += ["| Severity | Rule | Category | Location | Finding |", "|---|---|---|---|---|"]
        for f in result.findings:
            msg = (f.message + (f" ({f.evidence})" if f.evidence else "")).replace("|", "\\|")
            lines.append(f"| {f.severity.upper()} | {f.rule_id} | {f.category} | `{f.file}:{f.line}` | {msg} |")
    return "\n".join(lines) + "\n"


def render_sarif(result, rules) -> str:
    rule_list = list(rules.values())
    index = {r.id: i for i, r in enumerate(rule_list)}
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": TOOL_NAME, "version": __version__, "semanticVersion": __version__, "informationUri": HOMEPAGE,
                                "rules": [{"id": r.id, "name": r.name, "shortDescription": {"text": r.summary},
                                           "fullDescription": {"text": r.summary}, "help": {"text": r.remediation, "markdown": r.remediation},
                                           "helpUri": f"{HOMEPAGE}#rules", "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
                                           "properties": {"security-severity": SECURITY_SEVERITY[r.severity], "tags": ["security", r.category]}}
                                          for r in rule_list]}},
            "results": [{"ruleId": f.rule_id, "ruleIndex": index[f.rule_id], "level": SARIF_LEVEL[f.severity],
                         "message": {"text": f.message + (f" ({f.evidence})" if f.evidence else "")},
                         "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file}, "region": {"startLine": max(1, f.line)}}}],
                         "partialFingerprints": {"repoSentinel/v1": f.fingerprint},
                         "properties": {"severity": f.severity, "category": f.category, **({"commit": f.commit} if f.commit else {})}}
                        for f in result.findings],
        }],
    }
    return json.dumps(doc, indent=2) + "\n"


def render_html(result, rules) -> str:
    n = counts(result)
    colors = {"critical": "#ff3b5c", "high": "#ff7a45", "medium": "#ffc53d", "low": "#36cfc9", "info": "#8c8c8c"}
    cards = "".join(f'<div class="card"><b style="color:{colors[s]}">{n[s]}</b><span>{s}</span></div>' for s in reversed(SEVERITIES))
    rows = "".join(
        f'<tr><td><span class="sev" style="background:{colors[f.severity]}">{f.severity.upper()}</span></td>'
        f'<td><code>{f.rule_id}</code><br><small>{html.escape(f.name)}</small></td><td>{html.escape(f.category)}</td>'
        f'<td><code>{html.escape(f.file)}:{f.line}</code>{"<br><small>commit " + html.escape(f.commit) + "</small>" if f.commit else ""}</td>'
        f'<td>{html.escape(f.message)}{"<br><code>" + html.escape(f.evidence) + "</code>" if f.evidence else ""}'
        f'<details><summary>Fix</summary>{html.escape(rules[f.rule_id].remediation.replace(chr(96), ""))}</details></td></tr>'
        for f in result.findings) or '<tr><td colspan="5">✔ No issues found.</td></tr>'
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>repo-sentinel report</title><style>
body{{margin:0;font:14px/1.5 Inter,system-ui,sans-serif;background:#0b0f17;color:#d6deeb}}
header{{padding:32px 40px;background:linear-gradient(120deg,#101a33,#1b0f2e);border-bottom:1px solid #222b3d}}
h1{{margin:0;font-size:26px}} h1 span{{color:#6aa9ff}} .meta{{color:#8b95a7}}
.cards{{display:flex;gap:12px;padding:24px 40px}} .card{{background:#121826;border:1px solid #222b3d;border-radius:12px;padding:14px 20px;min-width:90px}}
.card b{{display:block;font-size:26px}} .card span{{color:#8b95a7;text-transform:uppercase;font-size:11px;letter-spacing:1px}}
table{{width:calc(100% - 80px);margin:0 40px 40px;border-collapse:collapse;background:#121826;border-radius:12px;overflow:hidden}}
th,td{{padding:10px 14px;border-bottom:1px solid #1e2636;text-align:left;vertical-align:top}} th{{background:#161e2e;color:#8b95a7;font-weight:600}}
code{{font-family:JetBrains Mono,Menlo,monospace;font-size:12.5px;color:#c3e88d}} .sev{{color:#0b0f17;font-weight:700;border-radius:6px;padding:2px 8px;font-size:11px}}
details{{margin-top:4px;color:#8b95a7}} summary{{cursor:pointer;color:#6aa9ff}}
</style></head><body><header><h1>◆ <span>repo-sentinel</span> security report</h1>
<div class="meta">v{__version__} · mode {html.escape(result.mode)} · {result.files_scanned} file(s) scanned · {len(result.findings)} finding(s)</div></header>
<div class="cards">{cards}</div><table><thead><tr><th>Severity</th><th>Rule</th><th>Category</th><th>Location</th><th>Finding</th></tr></thead>
<tbody>{rows}</tbody></table></body></html>
"""


RENDERERS = {"json": render_json, "markdown": render_markdown, "sarif": render_sarif, "html": render_html}
