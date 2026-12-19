import io
import json
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import infra_foresight as ift  # noqa: E402

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")


def rc(address, type_, actions, after=None, mode="managed"):
    return {"address": address, "type": type_, "mode": mode,
            "change": {"actions": actions, "before": None, "after": after}}


def plan(*changes):
    return {"format_version": "1.2", "resource_changes": list(changes)}


def rules(p, kind="risk", **kw):
    """Rules of the findings of one kind ("risk" or "forecast")."""
    findings, _ = ift.evaluate(p, **kw)
    return [f.rule for f in findings if f.kind == kind]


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
        findings, changes = ift.evaluate(p)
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
        findings, _ = ift.evaluate(plan(ing, eg))
        self.assertEqual([f.address for f in findings], ["aws_security_group_rule.r"])
        self.assertIn("all ports", findings[0].reason)
        self.assertTrue(any("SSM" in t for t in findings[0].suggestions))

    def test_vpc_ingress_rule_resource(self):
        r = rc("aws_vpc_security_group_ingress_rule.r", "aws_vpc_security_group_ingress_rule",
               ["create"], {"cidr_ipv4": "0.0.0.0/0", "ip_protocol": "-1"})
        self.assertEqual(rules(plan(r)), ["open-ingress"])


class IamTests(unittest.TestCase):
    def pol(self, *statements, key="policy"):
        return rc("aws_iam_policy.p", "aws_iam_policy", ["create"], {key: policy(*statements)})

    def test_star_action(self):
        f, _ = ift.evaluate(plan(self.pol({"Effect": "Allow", "Action": "*", "Resource": "*"})))
        self.assertEqual([x.rule for x in f], ["iam-wildcard"])
        self.assertEqual(f[0].severity, "high")
        self.assertTrue(f[0].suggestions)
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
            code = ift.main(list(argv))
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
        self.assertIn("safer:", out)

    def test_foresight_sample(self):
        code, out, _ = self.run_cli(os.path.join(SAMPLES, "foresight.json"))
        self.assertEqual(code, 1)
        for rule in ("guard-removed", "endpoint-change", "downtime", "possible-rename",
                     "drift", "cert-expiry", "cost-jump", "blast radius"):
            self.assertIn(rule, out)

    def test_formats(self):
        path = os.path.join(SAMPLES, "foresight.json")
        code, out, _ = self.run_cli(path, "--format", "json")
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data["status"], "fail")
        self.assertTrue(any(f["blast_radius"] for f in data["findings"]))
        code, out, _ = self.run_cli(path, "--format", "markdown")
        self.assertIn("| Rule |", out)

    def test_fail_on(self):
        p = os.path.join(SAMPLES, "safe.json")
        self.assertEqual(self.run_cli(p)[0], 0)
        self.assertEqual(self.run_cli(os.path.join(SAMPLES, "risky.json"), "--fail-on", "none")[0], 0)
        replace_only = plan(rc("aws_instance.a", "aws_instance", ["create", "delete"]))
        findings, _ = ift.evaluate(replace_only)
        self.assertEqual(ift.failing(findings, "high"), [])
        self.assertTrue(ift.failing(findings, "medium"))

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
            ift.evaluate({"foo": 1})

    def test_empty_plan_passes(self):
        self.assertEqual(ift.evaluate({"format_version": "1.2"}), ([], 0))


class AgentModeTests(unittest.TestCase):
    def run_agent(self, *argv):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = ift.main(list(argv) + ["--format", "agent"])
        text = out.getvalue()
        self.assertEqual(text.strip().count("\n"), 0, "agent output must be one line")
        return code, json.loads(text)

    def test_block_on_risky_sample(self):
        code, v = self.run_agent(os.path.join(SAMPLES, "risky.json"))
        self.assertEqual(code, 1)
        self.assertEqual(v["verdict"], "block")
        self.assertFalse(v["safe_to_apply"])
        self.assertIn("Do NOT run `terraform apply`", v["instruction"])
        self.assertTrue(all(i["severity"] == "high" for i in v["block"]))
        self.assertTrue(all("fix" in i for i in v["block"]))

    def test_proceed_on_safe_sample(self):
        code, v = self.run_agent(os.path.join(SAMPLES, "safe.json"))
        self.assertEqual(code, 0)
        self.assertEqual((v["verdict"], v["safe_to_apply"], v["block"], v["review"]),
                         ("proceed", True, [], []))

    def test_review_when_below_threshold(self):
        findings, changes = ift.evaluate(plan(rc("aws_instance.a", "aws_instance", ["delete"])))
        v = ift.agent_verdict(findings, changes)
        self.assertEqual(v["verdict"], "review")
        self.assertEqual([i["rule"] for i in v["review"]], ["destroy"])
        self.assertEqual(ift.agent_verdict(findings, changes, "medium")["verdict"], "block")

    def test_info_only_is_proceed_with_notes(self):
        r = rc("aws_iam_access_key.k", "aws_iam_access_key", ["create"], {})
        v = ift.agent_verdict(*ift.evaluate(plan(r)))
        self.assertEqual(v["verdict"], "proceed")
        self.assertEqual(len(v["notes"]), 1)

    def test_blast_is_compact(self):
        _, v = self.run_agent(os.path.join(SAMPLES, "foresight.json"))
        db = next(i for i in v["block"] if i["address"] == "aws_db_instance.orders")
        self.assertEqual(db["blast"], 3)
        self.assertLessEqual(len(db["affects"]), 3)


def cfg(resources, outputs=None, module_calls=None):
    return {"root_module": {"resources": resources, "outputs": outputs or {},
                            "module_calls": module_calls or {}}}


def res(address, **refs):
    return {"address": address, "type": address.split(".")[0], "name": address.split(".")[1],
            "expressions": {k: {"references": v} for k, v in refs.items()}}


class BlastRadiusTests(unittest.TestCase):
    def test_transitive_dependents_and_outputs(self):
        p = plan(rc("aws_db_instance.db", "aws_db_instance", ["delete"]))
        p["configuration"] = cfg(
            [res("aws_db_instance.db"),
             res("aws_ssm_parameter.url", value=["aws_db_instance.db.endpoint", "aws_db_instance.db"]),
             res("aws_lambda_function.fn", environment=["aws_ssm_parameter.url.name"])],
            outputs={"db": {"expression": {"references": ["aws_db_instance.db.address"]}}})
        f, _ = ift.evaluate(p)
        self.assertEqual(f[0].blast, ["aws_ssm_parameter.url", "output.db", "aws_lambda_function.fn"])

    def test_module_inputs_and_indexes(self):
        p = plan(rc("aws_lb.web[0]", "aws_lb", ["delete"]))
        p["configuration"] = cfg([res("aws_lb.web")], module_calls={
            "dns": {"expressions": {"target": {"references": ["aws_lb.web[0].dns_name"]}},
                    "module": {"resources": []}}})
        f, _ = ift.evaluate(p)
        self.assertEqual(f[0].blast, ["module.dns"])
        self.assertEqual(f[0].severity, "high")  # destroy with dependents escalates

    def test_state_depends_on(self):
        p = plan(rc("aws_vpc.main", "aws_vpc", ["delete"]))
        p["prior_state"] = {"values": {"root_module": {"resources": [
            {"address": "aws_subnet.a", "depends_on": ["aws_vpc.main"]}]}}}
        f, _ = ift.evaluate(p)
        self.assertEqual(f[0].blast, ["aws_subnet.a"])

    def test_no_dependents_stays_medium(self):
        f, _ = ift.evaluate(plan(rc("aws_instance.a", "aws_instance", ["delete"])))
        self.assertEqual((f[0].rule, f[0].severity, f[0].blast), ("destroy", "medium", []))


class GuardAndForecastTests(unittest.TestCase):
    def upd(self, address, before, after):
        r = rc(address, address.split(".")[0], ["update"], after)
        r["change"]["before"] = before
        return r

    def test_guard_removed(self):
        p = plan(self.upd("aws_db_instance.d", {"deletion_protection": True}, {"deletion_protection": False}),
                 self.upd("aws_s3_bucket.b", {"force_destroy": False}, {"force_destroy": True}),
                 self.upd("aws_db_instance.e", {"deletion_protection": False}, {"deletion_protection": True}))
        f, _ = ift.evaluate(p)
        self.assertEqual(sorted(x.address for x in f if x.rule == "guard-removed"),
                         ["aws_db_instance.d", "aws_s3_bucket.b"])

    def test_replace_forecasts(self):
        delete_first = rc("aws_lb.a", "aws_lb", ["delete", "create"])
        create_first = rc("aws_lb.b", "aws_lb", ["create", "delete"])
        f, _ = ift.evaluate(plan(delete_first, create_first))
        got = sorted((x.address, x.rule) for x in f if x.kind == "forecast")
        self.assertEqual(got, [("aws_lb.a", "downtime"), ("aws_lb.a", "endpoint-change"),
                               ("aws_lb.b", "endpoint-change")])

    def test_replace_paths_in_reason(self):
        r = rc("aws_db_instance.d", "aws_db_instance", ["delete", "create"])
        r["change"]["replace_paths"] = [["engine_version"]]
        r["change"]["before"] = {"skip_final_snapshot": True}
        f, _ = ift.evaluate(plan(r))
        self.assertIn("engine_version", f[0].reason)
        self.assertIn("NO final snapshot", f[0].reason)

    def test_possible_rename(self):
        p = plan(rc("aws_instance.old", "aws_instance", ["delete"]),
                 rc("aws_instance.new", "aws_instance", ["create"], {}))
        f, _ = ift.evaluate(p)
        ren = [x for x in f if x.rule == "possible-rename"]
        self.assertEqual(len(ren), 1)
        self.assertIn("moved { from = aws_instance.old  to = aws_instance.new }", ren[0].suggestions[0])

    def test_cost_and_scale(self):
        p = plan(self.upd("aws_instance.a", {"instance_type": "t3.small"}, {"instance_type": "t3.2xlarge"}),
                 self.upd("aws_instance.b", {"instance_type": "m5.xlarge"}, {"instance_type": "m5.large"}),
                 self.upd("aws_eks_node_group.n", {"desired_size": 2}, {"desired_size": 6}),
                 self.upd("aws_ecs_service.s", {"desired_count": 3, "count": 3}, {"count": 0}))
        got = sorted((x.address, x.rule) for x in ift.evaluate(p)[0])
        self.assertEqual(got, [("aws_ecs_service.s", "scale-to-zero"),
                               ("aws_eks_node_group.n", "cost-jump"),
                               ("aws_instance.a", "cost-jump")])

    def test_size_rank(self):
        self.assertLess(ift.size_rank("db.t3.medium"), ift.size_rank("db.r6g.large"))
        self.assertLess(ift.size_rank("m5.xlarge"), ift.size_rank("m5.4xlarge"))
        self.assertLess(ift.size_rank("n2-standard-4"), ift.size_rank("n2-standard-16"))
        self.assertLess(ift.size_rank("Standard_D2s_v5"), ift.size_rank("Standard_D8s_v5"))
        self.assertIsNone(ift.size_rank(None))

    def test_cert_expiry_and_keys(self):
        p = plan(rc("tls_self_signed_cert.c", "tls_self_signed_cert", ["create"], {"validity_period_hours": 48}),
                 rc("tls_self_signed_cert.ok", "tls_self_signed_cert", ["create"], {"validity_period_hours": 8760}),
                 rc("aws_iam_access_key.k", "aws_iam_access_key", ["create"], {}))
        got = sorted((x.address, x.rule) for x in ift.evaluate(p)[0])
        self.assertEqual(got, [("aws_iam_access_key.k", "static-credential"),
                               ("tls_self_signed_cert.c", "cert-expiry")])

    def test_drift(self):
        p = plan()
        p["resource_drift"] = [rc("aws_security_group.x", "aws_security_group", ["update"], {}),
                               rc("aws_instance.y", "aws_instance", ["delete"])]
        self.assertEqual(rules(p, kind="forecast"), ["drift", "drift"])
        self.assertEqual(rules(p, kind="forecast", ignore={"aws_instance.y"}), ["drift"])


if __name__ == "__main__":
    unittest.main()
