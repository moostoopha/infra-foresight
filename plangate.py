#!/usr/bin/env python3
"""plangate: flag risky changes in a Terraform plan before they hit production.

Usage:
    terraform show -json tfplan > plan.json
    plangate plan.json            # exit 0 = PASS, 1 = FAIL, 2 = bad input
"""
import argparse
import json
import sys

__version__ = "0.1.0"

# Resource types whose destruction loses data.
STATEFUL_TYPES = {
    # AWS
    "aws_db_instance", "aws_rds_cluster", "aws_rds_cluster_instance",
    "aws_dynamodb_table", "aws_s3_bucket", "aws_ebs_volume",
    "aws_efs_file_system", "aws_elasticache_cluster",
    "aws_elasticache_replication_group", "aws_redshift_cluster",
    "aws_docdb_cluster", "aws_neptune_cluster", "aws_opensearch_domain",
    "aws_elasticsearch_domain", "aws_kinesis_stream", "aws_sqs_queue",
    "aws_backup_vault", "aws_kms_key",
    # GCP
    "google_sql_database_instance", "google_sql_database",
    "google_storage_bucket", "google_compute_disk", "google_bigquery_dataset",
    "google_bigquery_table", "google_spanner_instance", "google_spanner_database",
    # Azure
    "azurerm_storage_account", "azurerm_storage_container",
    "azurerm_mssql_database", "azurerm_mssql_server",
    "azurerm_postgresql_flexible_server", "azurerm_mysql_flexible_server",
    "azurerm_cosmosdb_account", "azurerm_managed_disk",
}

OPEN_CIDRS = {"0.0.0.0/0", "::/0"}


class Finding:
    def __init__(self, rule, address, reason):
        self.rule = rule
        self.address = address
        self.reason = reason

    def __repr__(self):
        return f"Finding({self.rule!r}, {self.address!r}, {self.reason!r})"


# --- individual checks -------------------------------------------------------

def check_destroy(rc):
    actions = rc["change"]["actions"]
    if "delete" not in actions:
        return []
    replace = "create" in actions
    verb = "REPLACED (destroy + create)" if replace else "DESTROYED"
    if rc["type"] in STATEFUL_TYPES:
        return [Finding("data-loss", rc["address"],
                        f"{rc['type']} will be {verb}; stored data may be lost")]
    return [Finding("replace" if replace else "destroy", rc["address"],
                    f"resource will be {verb}")]


def _open(cidrs):
    return sorted(set(cidrs or []) & OPEN_CIDRS)


def _port_range(rule):
    lo, hi = rule.get("from_port"), rule.get("to_port")
    proto = rule.get("protocol", rule.get("ip_protocol"))
    if str(proto) == "-1" or (lo == 0 and hi in (0, 65535)):
        return "all ports"
    return f"port {lo}" if lo == hi else f"ports {lo}-{hi}"


def check_open_ingress(rc):
    after = rc["change"].get("after") or {}
    found = []
    if rc["type"] == "aws_security_group":
        for rule in after.get("ingress") or []:
            cidrs = _open(rule.get("cidr_blocks")) + _open(rule.get("ipv6_cidr_blocks"))
            if cidrs:
                found.append((cidrs, _port_range(rule)))
    elif rc["type"] == "aws_security_group_rule" and after.get("type") == "ingress":
        cidrs = _open(after.get("cidr_blocks")) + _open(after.get("ipv6_cidr_blocks"))
        if cidrs:
            found.append((cidrs, _port_range(after)))
    elif rc["type"] == "aws_vpc_security_group_ingress_rule":
        cidrs = _open([after.get("cidr_ipv4"), after.get("cidr_ipv6")])
        if cidrs:
            found.append((cidrs, _port_range(after)))
    return [Finding("open-ingress", rc["address"],
                    f"ingress from {', '.join(c)} on {ports}")
            for c, ports in found]


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _policy_docs(after):
    """Yield parsed JSON policy documents found in a resource's attributes."""
    for key in ("policy", "assume_role_policy"):
        raw = after.get(key)
        if isinstance(raw, str) and raw.strip().startswith("{"):
            try:
                yield key, json.loads(raw)
            except json.JSONDecodeError:
                pass
    for inline in after.get("inline_policy") or []:  # aws_iam_role inline blocks
        raw = inline.get("policy") if isinstance(inline, dict) else None
        if isinstance(raw, str) and raw.strip().startswith("{"):
            try:
                yield f"inline_policy[{inline.get('name', '?')}]", json.loads(raw)
            except json.JSONDecodeError:
                pass


def check_iam_wildcards(rc):
    after = rc["change"].get("after") or {}
    findings = []
    for key, doc in _policy_docs(after):
        for stmt in _as_list(doc.get("Statement")):
            if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
                continue
            sid = f" (Sid {stmt['Sid']})" if stmt.get("Sid") else ""
            actions = [a for a in _as_list(stmt.get("Action"))
                       if a == "*" or str(a).endswith(":*")]
            if actions:
                resources = _as_list(stmt.get("Resource"))
                on = " on Resource \"*\"" if "*" in resources else ""
                findings.append(Finding(
                    "iam-wildcard", rc["address"],
                    f"{key} allows Action {', '.join(map(repr, actions))}{on}{sid}"))
            if "NotAction" in stmt:
                findings.append(Finding(
                    "iam-wildcard", rc["address"],
                    f"{key} uses Allow + NotAction (grants everything else){sid}"))
            principal = stmt.get("Principal")
            if principal == "*" or (isinstance(principal, dict)
                                    and "*" in _as_list(principal.get("AWS"))):
                findings.append(Finding(
                    "iam-wildcard", rc["address"],
                    f"{key} allows Principal \"*\" (anyone){sid}"))
    return findings


CHECKS = [check_destroy, check_open_ingress, check_iam_wildcards]


# --- driver ------------------------------------------------------------------

def evaluate(plan, ignore=()):
    """Return (findings, number_of_changes) for a parsed plan dict."""
    if not isinstance(plan, dict) or ("resource_changes" not in plan and "format_version" not in plan):
        raise ValueError("not a Terraform plan JSON (use `terraform show -json <planfile>`)")
    findings, changes = [], 0
    for rc in plan.get("resource_changes") or []:
        if rc.get("mode") == "data":
            continue
        actions = rc.get("change", {}).get("actions", [])
        if actions in (["no-op"], ["read"]) or not actions:
            continue
        changes += 1
        if rc["address"] in ignore:
            continue
        for check in CHECKS:
            findings.extend(check(rc))
    return findings, changes


def render(findings, changes):
    lines = []
    if not findings:
        lines.append(f"plangate: PASS - {changes} resource change(s), no risky changes found")
        return "\n".join(lines)
    lines.append(f"plangate: FAIL - {len(findings)} issue(s) in {changes} resource change(s)")
    lines.append("")
    width = max(len(f.rule) for f in findings)
    for f in findings:
        lines.append(f"  [{f.rule.ljust(width)}]  {f.address}")
        lines.append(f"  {' ' * (width + 2)}   -> {f.reason}")
    lines.append("")
    lines.append("Review the changes above. To accept an intentional change, rerun with "
                 "--ignore <address>.")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="plangate",
        description="Gate a Terraform plan (terraform show -json) on risky changes.")
    parser.add_argument("plan", help="path to plan JSON, or - for stdin")
    parser.add_argument("--ignore", action="append", default=[], metavar="ADDRESS",
                        help="resource address to skip (repeatable)")
    parser.add_argument("--version", action="version", version=f"plangate {__version__}")
    args = parser.parse_args(argv)

    try:
        if args.plan == "-":
            plan = json.load(sys.stdin)
        else:
            with open(args.plan, encoding="utf-8") as fh:
                plan = json.load(fh)
        findings, changes = evaluate(plan, ignore=set(args.ignore))
    except (OSError, ValueError) as exc:  # JSONDecodeError is a ValueError
        print(f"plangate: ERROR - {exc}", file=sys.stderr)
        return 2

    print(render(findings, changes))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
