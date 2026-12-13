import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "examples"))

import generate_demo_repo  # noqa: E402
from reposentinel.cli import main  # noqa: E402
from reposentinel.scanner import ALL_RULES, IgnoreRules, parse_added_lines  # noqa: E402

AWS = "".join(["AK", "IA", "Z7Q4M2X9P1R6T3V8"])


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


class DemoRepoTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "demo"
        with redirect_stdout(io.StringIO()):
            sys.argv = ["gen", str(self.repo)]
            generate_demo_repo.main()

    def tearDown(self):
        self.tmp.cleanup()

    def test_demo_repo_findings(self):
        code, out, _ = run(str(self.repo), "-f", "json")
        self.assertEqual(code, 1)
        data = json.loads(out)
        rules = {f["rule_id"] for f in data["findings"]}
        expected = {"SEC001", "SEC002", "SEC006", "SEC012", "SEC018", "SEC025", "SEC046", "SEC048", "SEC100",
                    "GHA001", "GHA002", "GHA003", "GHA005", "DKR001", "DKR002", "DKR003", "DKR004", "DKR005", "DKR006", "DKR009"}
        self.assertTrue(expected <= rules, expected - rules)
        self.assertNotIn("changeme", out)

    def test_ignore_file_and_exclude(self):
        (self.repo / ".reposentinelignore").write_text("# ignore generated stuff\napp/\n.env\ndeploy/*\n")
        _, out, _ = run(str(self.repo), "-f", "json", "--fail-on", "none")
        files = {f["file"] for f in json.loads(out)["findings"]}
        self.assertEqual(files, {"Dockerfile", ".github/workflows/pr-triage.yml"})
        _, out, _ = run(str(self.repo), "-f", "json", "--exclude", "Dockerfile", "--exclude", ".github/")
        self.assertFalse(any(f["file"] in ("Dockerfile",) or f["file"].startswith(".github") for f in json.loads(out)["findings"]))

    def test_baseline_roundtrip(self):
        base = Path(self.tmp.name) / "baseline.json"
        self.assertEqual(run(str(self.repo), "--write-baseline", str(base))[0], 0)
        code, out, _ = run(str(self.repo), "--baseline", str(base), "-f", "json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["summary"]["total"], 0)
        self.assertGreater(data["summary"]["suppressed"], 10)

    def test_sarif_and_html(self):
        _, sarif, _ = run(str(self.repo), "-f", "sarif")
        doc = json.loads(sarif)
        self.assertEqual(doc["version"], "2.1.0")
        rules = doc["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), len(ALL_RULES))
        for res in doc["runs"][0]["results"]:
            self.assertEqual(rules[res["ruleIndex"]]["id"], res["ruleId"])
        _, page, _ = run(str(self.repo), "-f", "html")
        self.assertTrue(page.startswith("<!doctype html>"))
        self.assertNotIn(AWS, page + sarif)

    def test_fail_on_threshold(self):
        self.assertEqual(run(str(self.repo), "--fail-on", "none", "--no-color")[0], 0)
        self.assertEqual(run(str(self.repo), "--min-severity", "critical", "--fail-on", "critical", "--no-color")[0], 1)


class GitModeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        git(self.repo, "init", "-q", "-b", "main")
        git(self.repo, "config", "user.email", "t@example.com")
        git(self.repo, "config", "user.name", "t")

    def tearDown(self):
        self.tmp.cleanup()

    def test_staged_mode_only_sees_added_lines(self):
        Path(self.repo, "a.py").write_text("x = 1\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "init")
        Path(self.repo, "a.py").write_text(f"x = 1\nkey = '{AWS}'\n")
        git(self.repo, "add", ".")
        code, out, _ = run(self.repo, "--staged", "-f", "json")
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual([(f["rule_id"], f["line"]) for f in data["findings"]], [("SEC001", 2)])

    def test_history_finds_deleted_secret(self):
        Path(self.repo, "a.py").write_text(f"key = '{AWS}'\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "oops")
        Path(self.repo, "a.py").write_text("key = os.environ['KEY']\n")
        git(self.repo, "commit", "-qam", "fix")
        self.assertEqual(run(self.repo, "--no-color")[0], 0)  # working tree is clean now
        code, out, _ = run(self.repo, "--history", "-f", "json")
        f = json.loads(out)["findings"]
        self.assertEqual(code, 1)
        self.assertEqual(len(f), 1)
        self.assertEqual(len(f[0]["commit"]), 12)

    def test_not_a_repo(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(run(d, "--history")[0], 2)


class UnitTests(unittest.TestCase):
    def test_parse_added_lines(self):
        diff = "commit:abcdef1234567890\ndiff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,0 +5,2 @@\n+one\n+two\n"
        self.assertEqual(list(parse_added_lines(diff)), [("abcdef123456", "x", 5, "one"), ("abcdef123456", "x", 6, "two")])

    def test_ignore_rules(self):
        ig = IgnoreRules(["node_modules/", "*.min.js", "docs/secret.md", "# comment"])
        self.assertTrue(ig.ignored("node_modules/a/b.js"))
        self.assertTrue(ig.ignored("static/app.min.js"))
        self.assertTrue(ig.ignored("docs/secret.md"))
        self.assertFalse(ig.ignored("src/app.js"))

    def test_list_rules(self):
        code, out, _ = run("--list-rules")
        self.assertEqual(code, 0)
        self.assertGreaterEqual(len(out.splitlines()), 70)

    def test_missing_path(self):
        self.assertEqual(run("/nope/nope")[0], 2)


if __name__ == "__main__":
    unittest.main()
