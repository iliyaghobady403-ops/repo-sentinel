import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reposentinel.secrets import RULES, scan_line, scan_text, shannon_entropy  # noqa: E402


def j(*parts):
    return "".join(parts)


SAMPLES = {
    "SEC001": j("AK", "IA", "Z7Q4M2X9P1R6T3V8"),
    "SEC004": j("AI", "za", "SyD4k8Lm2Nq7Rt1Vx5Bz9Cw3Ef6Gh0Jk2Lq"),
    "SEC006": j("gh", "p_", "R7xK2mQ9vL4tN8wP1sZ6yB3cF5hJ0dG2aE9u"),
    "SEC011": j("gl", "pat-", "Xk2Lm9Qv4Tz7Np1Rs8Wb"),
    "SEC012": j("sk-", "proj-", "Xr4Tq9Lm2Vz7Kp1Nw8Bs3Hd6Jf0Gy5Ca2Ue7Io4Pl9Mn"),
    "SEC013": j("sk-", "ant-", "api03-", "A" * 40, "b" * 45),
    "SEC014": j("hf", "_", "QwZrTyUiOpLkJhGfDsAzXcVbNmQwErTyUi"),
    "SEC018": j("sk_", "live_", "4eC39HqLyjWDarjtT1zdp7dc"),
    "SEC021": j("xo", "xb-", "2481357911-7531902468-Xq9Lm2Vz7Kp1"),
    "SEC025": j("7012345678", ":AA", "Hk3Lm9Qx2Vb7Nc4Zp8Rt1Wy6Sd0Fg5Ju2"),
    "SEC030": j("np", "m_", "Ab3dEf6hIj9lMn2pQr5tUv8xYz1BcDe4FgHi"),
    "SEC035": j("sb", "p_", "0123abcd" * 5),
    "SEC046": j("-----BEGIN ", "RSA PRIVATE KEY-----"),
    "SEC047": j("ey", "JhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
    "SEC048": j("postgres", "ql://", "app:", "S3cr3tPassw0rd", "@db.internal:5432/prod"),
}


class SecretRuleTests(unittest.TestCase):
    def test_rule_catalogue_has_50_plus_rules(self):
        self.assertGreaterEqual(len(RULES), 50)

    def test_each_sample_is_detected_by_its_rule(self):
        for rid, token in SAMPLES.items():
            with self.subTest(rule=rid):
                found = {f.rule_id for f in scan_line(f'value = "{token}"', "x.py", 1)}
                self.assertIn(rid, found)

    def test_evidence_is_redacted(self):
        token = SAMPLES["SEC006"]
        f = scan_line(f"token: {token}", "x.yml", 3)[0]
        self.assertNotIn(token, f.evidence)
        self.assertTrue(f.evidence.startswith(token[:4]))
        self.assertEqual(f.line, 3)

    def test_documented_example_key_is_ignored(self):
        self.assertEqual(scan_line("aws_key = 'AKIAIOSFODNN7EXAMPLE'", "x.py", 1), [])

    def test_inline_allow_comment(self):
        self.assertEqual(scan_line(f'k = "{SAMPLES["SEC018"]}"  # reposentinel:ignore', "x.py", 1), [])

    def test_generic_entropy_detector(self):
        hits = scan_line('client_secret = "f9A2kQ7zL1pX8mR3vT"', "x.py", 1)
        self.assertEqual([f.rule_id for f in hits], ["SEC100"])

    def test_generic_detector_skips_low_entropy_and_placeholders(self):
        for line in ('password = "aaaaaaaaaaaaaaaa"', 'api_key = "your_api_key_here"', 'token = "${GITHUB_TOKEN}xx"',
                     'secret = os.environ["SECRET_VALUE_NAME"]'):
            with self.subTest(line=line):
                self.assertEqual(scan_line(line, "x.py", 1), [])

    def test_no_entropy_flag(self):
        self.assertEqual(scan_line('client_secret = "f9A2kQ7zL1pX8mR3vT"', "x.py", 1, entropy=False), [])

    def test_shannon_entropy(self):
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(shannon_entropy("abcd"), 2.0)

    def test_scan_text_line_numbers(self):
        text = "a = 1\nb = 2\nkey = '" + SAMPLES["SEC001"] + "'\n"
        self.assertEqual([f.line for f in scan_text(text, "c.py")], [3])

    def test_fingerprint_stable_across_line_moves(self):
        a = scan_line(f'k="{SAMPLES["SEC018"]}"', "c.py", 1)[0]
        b = scan_line(f'k="{SAMPLES["SEC018"]}"', "c.py", 40)[0]
        self.assertEqual(a.fingerprint, b.fingerprint)


if __name__ == "__main__":
    unittest.main()
