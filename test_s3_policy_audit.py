import json
import os
import tempfile
import unittest

from s3_policy_audit import audit_policy, audit_statement, principal_is_public, main


def stmt(**kw):
    base = {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:user/alice"},
            "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}
    base.update(kw)
    return base


class TestPrincipal(unittest.TestCase):
    def test_star_string_is_public(self):
        self.assertTrue(principal_is_public("*"))

    def test_aws_star_is_public(self):
        self.assertTrue(principal_is_public({"AWS": "*"}))

    def test_named_principal_not_public(self):
        self.assertFalse(principal_is_public({"AWS": "arn:aws:iam::123456789012:user/alice"}))


class TestStatementFindings(unittest.TestCase):
    def test_public_allow_is_high(self):
        fs = audit_statement(stmt(Principal="*"), 0)
        self.assertIn("high", [f["severity"] for f in fs])

    def test_public_with_condition_is_medium(self):
        fs = audit_statement(stmt(Principal="*", Condition={"StringEquals": {"aws:SourceVpce": "vpce-1"}}), 0)
        sev = [f["severity"] for f in fs]
        self.assertIn("medium", sev)
        self.assertNotIn("high", sev)

    def test_wildcard_action_flagged(self):
        fs = audit_statement(stmt(Action="s3:*"), 0)
        self.assertTrue(any("Wildcard action" in f["finding"] for f in fs))

    def test_public_write_is_high(self):
        fs = audit_statement(stmt(Principal="*", Action=["s3:PutObject"]), 0)
        self.assertTrue(any("write or delete" in f["finding"] for f in fs))

    def test_deny_statement_ignored(self):
        fs = audit_statement(stmt(Effect="Deny", Principal="*", Action="s3:*"), 0)
        self.assertEqual(fs, [])

    def test_private_scoped_allow_clean(self):
        fs = audit_statement(stmt(), 0)
        self.assertEqual(fs, [])


class TestPolicyAndCli(unittest.TestCase):
    def test_missing_version_is_low(self):
        fs = audit_policy({"Statement": [stmt()]})
        self.assertTrue(any(f["severity"] == "low" and "Version" in f["finding"] for f in fs))

    def test_example_has_expected_counts(self):
        with open(os.path.join(os.path.dirname(__file__), "example.json")) as fh:
            fs = audit_policy(json.load(fh))
        sev = [f["severity"] for f in fs]
        self.assertEqual(sev.count("high"), 3)
        self.assertEqual(sev.count("medium"), 2)

    def test_cli_exit_code_and_output(self):
        policy = {"Version": "2012-10-17", "Statement": [stmt(Principal="*")]}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(policy, fh)
            path = fh.name
        try:
            self.assertEqual(main(["prog", path]), 1)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
