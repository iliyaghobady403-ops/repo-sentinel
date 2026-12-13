"""Dockerfile / Containerfile hardening checks."""
from __future__ import annotations

import os
import re

from .models import Finding, Rule

RULES = {r.id: r for r in [
    Rule("DKR001", "runs-as-root", "medium", "dockerfile", "Container runs as root",
         "Create an unprivileged user and switch to it: `RUN useradd -r app && USER app`."),
    Rule("DKR002", "curl-pipe-shell", "high", "dockerfile", "Remote script is piped straight into a shell during the build",
         "Download to a file, verify its checksum/signature, then execute it."),
    Rule("DKR003", "add-remote-url", "medium", "dockerfile", "`ADD` fetches a remote URL without integrity verification",
         "Use `ADD --checksum=sha256:…` or `RUN curl … && sha256sum -c` instead."),
    Rule("DKR004", "secret-in-env-or-arg", "high", "dockerfile", "Secret baked into the image via ENV/ARG (visible in `docker history`)",
         "Use BuildKit secrets: `RUN --mount=type=secret,id=token …` and runtime env vars."),
    Rule("DKR005", "unpinned-base-image", "low", "dockerfile", "Base image uses `:latest` or no tag",
         "Pin a specific version tag and ideally a digest: `FROM python:3.12-slim@sha256:…`."),
    Rule("DKR006", "world-writable-permissions", "medium", "dockerfile", "`chmod 777` makes files world-writable",
         "Grant the minimum permissions required (e.g. `chmod 750`) and set ownership with `--chown`."),
    Rule("DKR007", "sudo-in-container", "low", "dockerfile", "`sudo` used inside a Dockerfile",
         "RUN already executes as the current USER; drop sudo and switch users explicitly."),
    Rule("DKR008", "tls-verification-disabled", "medium", "dockerfile", "TLS certificate verification is disabled",
         "Remove `curl -k` / `--insecure` / `--no-check-certificate` / `--trusted-host` and fix the CA bundle instead."),
    Rule("DKR009", "copy-without-dockerignore", "low", "dockerfile", "`COPY . .` without a `.dockerignore` can ship secrets and `.git` into the image",
         "Add a `.dockerignore` excluding `.git`, `.env*`, keys and build artefacts."),
]}

CODE_EXT = {".py", ".js", ".ts", ".go", ".rb", ".rs", ".java", ".md", ".json", ".yml", ".yaml", ".txt", ".sh", ".toml", ".lock"}
SECRET_NAME_RX = re.compile(r"(?i)(secret|token|passw(or)?d|api[_-]?key|private[_-]?key|access[_-]?key|credentials?)")


def is_dockerfile(path: str) -> bool:
    name = os.path.basename(path).lower()
    if name in ("dockerfile", "containerfile") or name.endswith(".dockerfile"):
        return True
    return name.startswith(("dockerfile.", "containerfile.")) and os.path.splitext(name)[1] not in CODE_EXT


def logical_lines(text: str):
    buf, start = "", None
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buf and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if start is None:
            start = i
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        yield start, (buf + line).strip()
        buf, start = "", None
    if buf:
        yield start or 1, buf.strip()


def _f(rule_id, message, file, line, evidence, severity=None):
    r = RULES[rule_id]
    return Finding(rule_id, r.name, severity or r.severity, r.category, message, file, line, evidence[:120], None, r.remediation, evidence)


def scan_dockerfile(text: str, file: str, directory: str | None = None) -> list[Finding]:
    findings: list[Finding] = []
    stages: list[str] = []
    last_user: tuple[int, str] | None = None
    final_from_line = 1
    for lineno, line in logical_lines(text):
        parts = line.split(None, 1)
        instr = parts[0].upper()
        rest = parts[1] if len(parts) > 1 else ""
        if instr == "FROM":
            tokens = [t for t in rest.split() if not t.startswith("--")]
            image = tokens[0] if tokens else ""
            if len(tokens) >= 3 and tokens[1].lower() == "as":
                stages.append(tokens[2].lower())
            final_from_line, last_user = lineno, None
            name_part = image.split("/")[-1]
            if image.lower() != "scratch" and image.lower() not in stages and "$" not in image and "@sha256:" not in image:
                if ":" not in name_part or name_part.endswith(":latest"):
                    findings.append(_f("DKR005", f"base image '{image}' is not pinned to a version", file, lineno, line))
        elif instr == "USER":
            last_user = (lineno, rest.split(":")[0].strip())
        elif instr == "RUN":
            if re.search(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", line):
                findings.append(_f("DKR002", "remote script is executed without verification", file, lineno, line))
            if re.search(r"\bchmod\s+(-R\s+)?0?777\b", line):
                findings.append(_f("DKR006", "files are made world-writable", file, lineno, line))
            if re.search(r"(^|[\s;&|])sudo\s", line):
                findings.append(_f("DKR007", "sudo is used inside the build", file, lineno, line))
            if re.search(r"(\bcurl\b[^;&|]*\s(-k|--insecure)\b)|--no-check-certificate|--trusted-host|\bnpm config set strict-ssl false|GIT_SSL_NO_VERIFY", line):
                findings.append(_f("DKR008", "TLS verification is disabled for a download", file, lineno, line))
        elif instr == "ADD":
            if re.search(r"\bhttps?://", rest) and "--checksum" not in rest:
                findings.append(_f("DKR003", "ADD downloads a remote file with no checksum", file, lineno, line))
        elif instr in ("ENV", "ARG"):
            pairs = re.findall(r"([A-Za-z_][A-Za-z0-9_]*)(?:=(\"[^\"]*\"|'[^']*'|\S+))?", rest) if "=" in rest or instr == "ARG" else []
            if instr == "ENV" and "=" not in rest and rest.split():
                key, _, value = rest.partition(" ")
                pairs = [(key, value.strip())]
            for key, value in pairs:
                if not SECRET_NAME_RX.search(key):
                    continue
                value = value.strip("'\"")
                if value and not value.startswith("$"):
                    findings.append(_f("DKR004", f"{instr} '{key}' bakes a secret value into an image layer", file, lineno, f"{instr} {key}=***"))
                elif instr == "ARG" and not value:
                    findings.append(_f("DKR004", f"build ARG '{key}' is used for a secret; build args are recorded in image history", file, lineno, f"ARG {key}", severity="low"))
        elif instr == "COPY":
            if re.match(r"^(--\S+\s+)*\.\s+\S+$", rest) and directory is not None and not os.path.exists(os.path.join(directory, ".dockerignore")):
                findings.append(_f("DKR009", "the whole build context is copied and no .dockerignore exists", file, lineno, line))
    if text.strip():
        if last_user is None:
            findings.append(_f("DKR001", "no USER instruction in the final stage — the container runs as root", file, final_from_line, "USER <missing>"))
        elif last_user[1].lower() in ("root", "0"):
            findings.append(_f("DKR001", "final USER is root", file, last_user[0], f"USER {last_user[1]}"))
    return findings
