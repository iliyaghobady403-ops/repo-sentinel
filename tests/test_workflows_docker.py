import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reposentinel.dockerfile import is_dockerfile, scan_dockerfile  # noqa: E402
from reposentinel.workflows import is_workflow, scan_workflow  # noqa: E402

D = "$"

GOOD_WF = f"""name: CI
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/build-push-action@0565240e2d4ab88bba5387d719585280857ece09 # v5
      - run: echo "building {D}{{{{ github.sha }}}}"
"""

BAD_WF = f"""name: triage
on:
  pull_request_target:
jobs:
  t:
    runs-on: [self-hosted, linux]
    permissions: write-all
    env:
      ACTIONS_ALLOW_UNSECURE_COMMANDS: true
    steps:
      - uses: actions/checkout@v4
        with:
          ref: {D}{{{{ github.event.pull_request.head.sha }}}}
      - uses: tj-actions/changed-files@v44
      - uses: some-org/bot@main
      - name: greet
        run: |
          echo "title: {D}{{{{ github.event.pull_request.title }}}}"
          echo {D}{{{{ secrets.TOKEN }}}}
      - uses: actions/github-script@v7
        with:
          script: |
            console.log("{D}{{{{ github.event.comment.body }}}}")
"""


def ids(fs):
    return [f.rule_id for f in fs]


class WorkflowTests(unittest.TestCase):
    def test_hardened_workflow_is_clean(self):
        self.assertEqual(scan_workflow(GOOD_WF, ".github/workflows/ci.yml"), [])

    def test_bad_workflow_detects_everything(self):
        fs = scan_workflow(BAD_WF, ".github/workflows/t.yml")
        self.assertTrue({"GHA001", "GHA002", "GHA003", "GHA004", "GHA005", "GHA006", "GHA007"} <= set(ids(fs)))
        self.assertEqual(ids(fs).count("GHA003"), 2)  # run block + github-script block
        self.assertNotIn("GHA008", ids(fs))  # superseded by GHA002

    def test_branch_ref_is_high_tag_is_medium(self):
        fs = {f.evidence.split("@")[-1]: f.severity for f in scan_workflow(BAD_WF, "w.yml") if f.rule_id == "GHA001"}
        self.assertEqual(fs, {"v44": "medium", "main": "high"})

    def test_first_party_actions_not_flagged(self):
        fs = scan_workflow(BAD_WF, "w.yml")
        self.assertFalse(any("actions/checkout" in (f.evidence or "") for f in fs if f.rule_id == "GHA001"))

    def test_missing_permissions_is_low(self):
        wf = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"
        fs = scan_workflow(wf, "w.yml")
        self.assertEqual([(f.rule_id, f.severity) for f in fs], [("GHA004", "low")])

    def test_pull_request_target_alone(self):
        wf = "on: pull_request_target\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
        self.assertEqual(ids(scan_workflow(wf, "w.yml")), ["GHA008"])

    def test_env_indirection_is_safe(self):
        wf = (f"on: issues\npermissions: {{}}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n"
              f"          TITLE: {D}{{{{ github.event.issue.title }}}}\n        run: echo \"$TITLE\"\n")
        self.assertEqual(scan_workflow(wf, "w.yml"), [])

    def test_is_workflow(self):
        self.assertTrue(is_workflow(".github/workflows/ci.yml"))
        self.assertTrue(is_workflow("action.yml"))
        self.assertFalse(is_workflow("config/ci.yml"))


class DockerfileTests(unittest.TestCase):
    BAD = ("FROM node:latest\nENV API_TOKEN=abc123\nARG NPM_TOKEN\nADD https://x.example/a.tgz /opt/\n"
           "RUN curl -fsSL https://x.example/i.sh | bash && \\\n    chmod -R 777 /app\nRUN sudo apt-get install -y git\n"
           "RUN curl -k https://x.example/f -o f\nCOPY . .\n")

    def test_bad_dockerfile(self):
        with tempfile.TemporaryDirectory() as d:
            fs = scan_dockerfile(self.BAD, "Dockerfile", d)
        self.assertEqual(sorted(set(ids(fs))), [f"DKR00{i}" for i in range(1, 10)])

    def test_continuation_line_numbers(self):
        fs = scan_dockerfile(self.BAD, "Dockerfile")
        self.assertEqual({f.rule_id: f.line for f in fs}["DKR006"], 5)

    def test_hardened_dockerfile(self):
        good = ("FROM python:3.12-slim@sha256:" + "a" * 64 + " AS build\nRUN pip install --no-cache-dir app==1.0\n"
                "FROM gcr.io/distroless/python3:nonroot\nCOPY --from=build /app /app\nUSER nonroot\n")
        self.assertEqual(scan_dockerfile(good, "Dockerfile"), [])

    def test_final_stage_root(self):
        fs = scan_dockerfile("FROM alpine:3.20 AS b\nUSER app\nFROM alpine:3.20\nRUN echo\n", "Dockerfile")
        self.assertEqual(ids(fs), ["DKR001"])

    def test_explicit_root_user(self):
        self.assertEqual(ids(scan_dockerfile("FROM alpine:3.20\nUSER root\n", "Dockerfile")), ["DKR001"])

    def test_stage_alias_and_scratch_not_unpinned(self):
        fs = scan_dockerfile("FROM golang:1.23 AS build\nFROM build\nFROM scratch\nUSER 65532\n", "Dockerfile")
        self.assertEqual(fs, [])

    def test_is_dockerfile(self):
        for n in ("Dockerfile", "Containerfile", "Dockerfile.prod", "api.dockerfile"):
            self.assertTrue(is_dockerfile(n))
        self.assertFalse(is_dockerfile("docker-compose.yml"))
        self.assertFalse(is_dockerfile("dockerfile.py"))


if __name__ == "__main__":
    unittest.main()
