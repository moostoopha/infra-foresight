import io
import json
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import plangate  # noqa: E402

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")


def rc(address, type_, actions, after=None, mode="managed"):
    return {"address": address, "type": type_, "mode": mode,
            "change": {"actions": actions, "before": None, "after": after}}


def plan(*changes):
    return {"format_version": "1.2", "resource_changes": list(changes)}


def rules(p, **kw):
    findings, _ = plangate.evaluate(p, **kw)
    return [f.rule for f in findings]


def policy(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


class DestroyTests(unittest.TestCase):
    def test_delete_is_flagged(self):
        self.assertEqual(rules(plan(rc("aws_instance.a", "aws_instance", ["delete"]))), ["destroy"])

    def test_replace_both_orders(self):
        for actions in (["delete", "create"], ["create", "delete"]):
            self.assertEqual(rules(plan(rc("aws_instance.a", "aws_instance", actions))), ["replace"])

    def test_stateful_destroy_is_data_loss(self):
        for t in ("aws_db_instance", "aws_s3_bucket", "aws_dynamodb_table", "google_sql_database_instance"):
            self.assertEqual(rules(plan(rc(f"{t}.x", t, ["delete"]))), ["data-loss"], t)

    def test_create_update_noop_read_pass(self):
        p = plan(rc("aws_instance.a", "aws_instance", ["create"], {}),
                 rc("aws_instance.b", "aws_instance", ["update"], {}),
                 rc("aws_s3_bucket.c", "aws_s3_bucket", ["no-op"], {}),
                 rc("data.aws_ami.d", "aws_ami", ["read"], mode="data"))
        findings, changes = plangate.evaluate(p)
        self.assertEqual(findings, [])
        self.assertEqual(changes, 2)


class IngressTests(unittest.TestCase):
    def sg(self, cidrs, ipv6=(), port=22):
        return rc("aws_security_group.s", "aws_security_group", ["create"], {"ingress": [
            {"from_port": port, "to_port": port, "protocol": "tcp",
             "cidr_blocks": list(cidrs), "ipv6_cidr_blocks": list(ipv6)}]})

    def test_open_ipv4_and_ipv6(self):
        self.assertEqual(rules(plan(self.sg(["0.0.0.0/0"]))), ["open-ingress"])
        self.assertEqual(rules(plan(self.sg([], ["::/0"]))), ["open-ingress"])

    def test_private_cidr_ok(self):
        self.assertEqual(rules(plan(self.sg(["10.0.0.0/8"]))), [])

    def test_open_egress_ok(self):
        r = rc("aws_security_group.s", "aws_security_group", ["create"],
               {"ingress": [], "egress": [{"cidr_blocks": ["0.0.0.0/0"]}]})
        self.assertEqual(rules(plan(r)), [])

    def test_sg_rule_resource(self):
        ing = rc("aws_security_group_rule.r", "aws_security_group_rule", ["create"],
                 {"type": "ingress", "from_port": 0, "to_port": 65535, "cidr_blocks": ["0.0.0.0/0"]})
        eg = rc("aws_security_group_rule.e", "aws_security_group_rule", ["create"],
                {"type": "egress", "cidr_blocks": ["0.0.0.0/0"]})
        findings, _ = plangate.evaluate(plan(ing, eg))
        self.assertEqual([f.address for f in findings], ["aws_security_group_rule.r"])
        self.assertIn("all ports", findings[0].reason)

    def test_vpc_ingress_rule_resource(self):
        r = rc("aws_vpc_security_group_ingress_rule.r", "aws_vpc_security_group_ingress_rule",
               ["create"], {"cidr_ipv4": "0.0.0.0/0", "ip_protocol": "-1"})
        self.assertEqual(rules(plan(r)), ["open-ingress"])


class IamTests(unittest.TestCase):
    def pol(self, *statements, key="policy"):
        return rc("aws_iam_policy.p", "aws_iam_policy", ["create"], {key: policy(*statements)})

    def test_star_action(self):
        f, _ = plangate.evaluate(plan(self.pol({"Effect": "Allow", "Action": "*", "Resource": "*"})))
        self.assertEqual([x.rule for x in f], ["iam-wildcard"])
        self.assertIn('Resource "*"', f[0].reason)

    def test_service_wildcard(self):
        self.assertEqual(rules(plan(self.pol({"Effect": "Allow", "Action": ["s3:*"], "Resource": "arn"}))),
                         ["iam-wildcard"])

    def test_specific_actions_ok(self):
        self.assertEqual(rules(plan(self.pol({"Effect": "Allow", "Action": ["s3:Get*"], "Resource": "*"}))), [])

    def test_deny_wildcard_ok(self):
        self.assertEqual(rules(plan(self.pol({"Effect": "Deny", "Action": "*", "Resource": "*"}))), [])

    def test_not_action(self):
        self.assertEqual(rules(plan(self.pol({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}))),
                         ["iam-wildcard"])

    def test_public_principal(self):
        r = rc("aws_s3_bucket_policy.p", "aws_s3_bucket_policy", ["create"], {"policy": policy(
            {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn"})})
        self.assertEqual(rules(plan(r)), ["iam-wildcard"])

    def test_unknown_or_invalid_policy_ignored(self):
        r = rc("aws_iam_policy.p", "aws_iam_policy", ["create"], {"policy": None})
        r2 = rc("aws_iam_policy.q", "aws_iam_policy", ["create"], {"policy": "{not json"})
        self.assertEqual(rules(plan(r, r2)), [])


class CliTests(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = plangate.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_safe_sample_passes(self):
        code, out, _ = self.run_cli(os.path.join(SAMPLES, "safe.json"))
        self.assertEqual(code, 0)
        self.assertIn("PASS", out)

    def test_risky_sample_fails(self):
        code, out, _ = self.run_cli(os.path.join(SAMPLES, "risky.json"))
        self.assertEqual(code, 1)
        self.assertIn("FAIL", out)
        for rule in ("data-loss", "replace", "destroy", "open-ingress", "iam-wildcard"):
            self.assertIn(rule, out)

    def test_ignore(self):
        p = plan(rc("aws_instance.a", "aws_instance", ["delete"]))
        self.assertEqual(rules(p, ignore={"aws_instance.a"}), [])

    def test_bad_input_exit_2(self):
        code, _, err = self.run_cli(os.path.join(SAMPLES, "..", "README.md"))
        self.assertEqual(code, 2)
        self.assertIn("ERROR", err)
        code, _, _ = self.run_cli("/nonexistent/plan.json")
        self.assertEqual(code, 2)

    def test_not_a_plan(self):
        with self.assertRaises(ValueError):
            plangate.evaluate({"foo": 1})

    def test_empty_plan_passes(self):
        self.assertEqual(plangate.evaluate({"format_version": "1.2"}), ([], 0))


if __name__ == "__main__":
    unittest.main()
