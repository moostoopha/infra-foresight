#!/usr/bin/env python3
"""infra-foresight: see what a Terraform plan will break *before* you apply it.

For every risky change it answers three questions:

  1. What breaks?        risk + blast radius (which resources and outputs depend on it)
  2. What's the safer way?  a concrete alternative (lifecycle, moved block, snapshot, ...)
  3. What happens next?  a forecast (new IPs/endpoints, downtime, expiring certs,
                          cost jumps, drift being overwritten, guards being removed)

Usage:
    terraform show -json tfplan > plan.json
    infra-foresight plan.json                 # exit 0 = PASS, 1 = FAIL, 2 = bad input
    infra-foresight plan.json --format markdown > report.md   # e.g. for a PR comment
    infra-foresight plan.json --format agent  # one-line JSON verdict for an AI agent
"""
import argparse
import json
import re
import sys
from collections import defaultdict, deque

__version__ = "0.2.0"

HIGH, MEDIUM, INFO = "high", "medium", "info"
SEVERITY_ORDER = {HIGH: 0, MEDIUM: 1, INFO: 2}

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
    # Kubernetes
    "kubernetes_persistent_volume", "kubernetes_persistent_volume_claim",
    "kubernetes_namespace",
}

# Types that get a new IP / hostname / endpoint when they are re-created.
ENDPOINT_TYPES = {
    "aws_instance": "public/private IP",
    "aws_eip": "Elastic IP address",
    "aws_lb": "DNS name",
    "aws_alb": "DNS name",
    "aws_elb": "DNS name",
    "aws_db_instance": "database endpoint",
    "aws_rds_cluster": "cluster endpoint",
    "aws_elasticache_cluster": "cache endpoint",
    "aws_elasticache_replication_group": "cache endpoint",
    "aws_cloudfront_distribution": "CloudFront domain",
    "aws_api_gateway_rest_api": "API URL",
    "aws_apigatewayv2_api": "API URL",
    "aws_lambda_function_url": "function URL",
    "aws_nat_gateway": "NAT egress IP (partners' allowlists)",
    "google_compute_instance": "IP address",
    "google_compute_address": "static IP",
    "google_compute_global_address": "static IP",
    "google_sql_database_instance": "connection name / IP",
    "azurerm_public_ip": "public IP",
    "azurerm_lb": "frontend IP",
    "kubernetes_service": "cluster IP / load balancer address",
}

# Attributes that act as a safety guard; turning them off is a precursor to data loss.
# (attribute, value that means "guard ON")
GUARDS = [
    ("deletion_protection", True),
    ("deletion_protection_enabled", True),
    ("prevent_destroy", True),
    ("force_destroy", False),
    ("skip_final_snapshot", False),
    ("enable_deletion_protection", True),
    ("termination_protection", True),
    ("disable_api_termination", True),
]

SIZE_ATTRS = ("instance_type", "instance_class", "node_type", "machine_type",
              "vm_size", "size", "sku_name", "tier")
CAPACITY_ATTRS = ("desired_capacity", "desired_size", "min_size", "count",
                  "replicas", "node_count", "instance_count", "number_of_nodes")

OPEN_CIDRS = {"0.0.0.0/0", "::/0"}

SIZE_WORDS = ["nano", "micro", "small", "medium", "large", "xlarge"]


class Finding:
    """One risk or forecast about one resource address."""

    def __init__(self, rule, address, reason, severity=MEDIUM, kind="risk",
                 suggestions=None, blast=None):
        self.rule = rule
        self.address = address
        self.reason = reason
        self.severity = severity
        self.kind = kind                    # "risk" or "forecast"
        self.suggestions = list(suggestions or [])
        self.blast = list(blast or [])      # dependent addresses (filled by evaluate)

    def to_dict(self):
        return {"rule": self.rule, "kind": self.kind, "severity": self.severity,
                "address": self.address, "reason": self.reason,
                "blast_radius": self.blast, "suggestions": self.suggestions}

    def __repr__(self):
        return f"Finding({self.rule!r}, {self.address!r}, {self.severity!r})"


# --- dependency graph (blast radius) -----------------------------------------

_INDEX = re.compile(r"\[[^\]]*\]")


def base_address(address):
    """`module.app.aws_instance.web[0]` -> `module.app.aws_instance.web`."""
    return _INDEX.sub("", address or "")


def _ref_to_address(ref, prefix):
    """Turn a configuration reference into a resource address (or None)."""
    parts = base_address(ref).split(".")
    if not parts or parts[0] in ("var", "local", "each", "count", "path", "terraform", "self"):
        return None
    if parts[0] == "module":
        return None  # module outputs are handled through module_calls
    if parts[0] == "data":
        return prefix + ".".join(parts[:3]) if len(parts) >= 3 else None
    return prefix + ".".join(parts[:2]) if len(parts) >= 2 else None


def _collect_refs(node, out):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "references" and isinstance(value, list):
                out.extend(v for v in value if isinstance(v, str))
            else:
                _collect_refs(value, out)
    elif isinstance(node, list):
        for item in node:
            _collect_refs(item, out)


def _walk_config(module, prefix, edges, outputs):
    for res in module.get("resources") or []:
        addr = prefix + res.get("address", "")
        refs = []
        _collect_refs(res.get("expressions") or {}, refs)
        _collect_refs(res.get("count_expression") or {}, refs)
        _collect_refs(res.get("for_each_expression") or {}, refs)
        for dep in res.get("depends_on") or []:
            refs.append(dep)
        for ref in refs:
            target = _ref_to_address(ref, prefix)
            if target and target != addr:
                edges[target].add(addr)
    for name, out in (module.get("outputs") or {}).items():
        refs = []
        _collect_refs(out.get("expression") or {}, refs)
        for ref in refs:
            target = _ref_to_address(ref, prefix)
            if target:
                label = f"{prefix}output.{name}" if prefix else f"output.{name}"
                edges[target].add(label)
                outputs.add(label)
    for name, call in (module.get("module_calls") or {}).items():
        # Inputs passed into a module: the whole module depends on those resources.
        refs = []
        _collect_refs(call.get("expressions") or {}, refs)
        _collect_refs(call.get("count_expression") or {}, refs)
        _collect_refs(call.get("for_each_expression") or {}, refs)
        for ref in refs:
            target = _ref_to_address(ref, prefix)
            if target:
                edges[target].add(f"{prefix}module.{name}")
        child = call.get("module") or {}
        _walk_config(child, f"{prefix}module.{name}.", edges, outputs)


def _walk_state(module, edges):
    for res in module.get("resources") or []:
        addr = base_address(res.get("address", ""))
        for dep in res.get("depends_on") or []:
            edges[base_address(dep)].add(addr)
    for child in module.get("child_modules") or []:
        _walk_state(child, edges)


def build_graph(plan):
    """Return {address: set(direct dependents)} from configuration + prior state."""
    edges = defaultdict(set)
    outputs = set()
    root = (plan.get("configuration") or {}).get("root_module") or {}
    _walk_config(root, "", edges, outputs)
    state_root = ((plan.get("prior_state") or {}).get("values") or {}).get("root_module") or {}
    _walk_state(state_root, edges)
    return edges


def blast_radius(graph, address, limit=50):
    """All transitive dependents of `address` (breadth-first, nearest first)."""
    start = base_address(address)
    seen, order, queue = {start}, [], deque([start])
    while queue and len(order) < limit:
        for dep in sorted(graph.get(queue.popleft(), ())):
            if dep not in seen:
                seen.add(dep)
                order.append(dep)
                queue.append(dep)
    return order


# --- helpers -----------------------------------------------------------------

def _actions(rc):
    return rc.get("change", {}).get("actions") or []


def _before(rc):
    return rc.get("change", {}).get("before") or {}


def _after(rc):
    return rc.get("change", {}).get("after") or {}


def _is_replace(rc):
    a = _actions(rc)
    return "delete" in a and "create" in a


def _paths_text(rc):
    paths = rc.get("change", {}).get("replace_paths") or []
    names = []
    for p in paths:
        if isinstance(p, list) and p:
            names.append(".".join(str(x) for x in p))
    return ", ".join(sorted(set(names)))


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def size_rank(value):
    """Rough ordering of instance sizes across clouds; None if unknown."""
    if not isinstance(value, str) or not value:
        return None
    tail = value.split(".")[-1].lower()
    m = re.fullmatch(r"(\d+)xlarge", tail)
    if m:
        return len(SIZE_WORDS) + int(m.group(1))
    if tail in SIZE_WORDS:
        return SIZE_WORDS.index(tail)
    m = re.search(r"(\d+)$", value)            # n2-standard-8, Standard_D4s_v5 -> 8 / 5
    if m and not value.lower().endswith(("_v2", "_v3", "_v4", "_v5", "_v6")):
        return int(m.group(1))
    m = re.search(r"[A-Za-z](\d+)[a-z]*_v\d+$", value)   # Standard_D4s_v5 -> 4
    if m:
        return int(m.group(1))
    return None


# --- risk checks -------------------------------------------------------------

def check_destroy(rc):
    actions = _actions(rc)
    if "delete" not in actions:
        return []
    replace = "create" in actions
    verb = "REPLACED (destroy + create)" if replace else "DESTROYED"
    t = rc["type"]
    why = _paths_text(rc)
    forced = f"; replacement forced by change to `{why}`" if why else ""
    if t in STATEFUL_TYPES:
        tips = [f"Take a snapshot/backup of {rc['address']} before applying."]
        if replace and why:
            tips.append(f"Avoid changing `{why}` if you can; it can't be updated in place.")
        tips.append("Add `lifecycle { prevent_destroy = true }` so this can't happen by accident.")
        nosnap = ""
        if t in ("aws_db_instance", "aws_rds_cluster"):
            if _before(rc).get("skip_final_snapshot") is True:
                nosnap = "; skip_final_snapshot = true, so NO final snapshot will be taken"
            tips.append("Keep `deletion_protection = true` and `skip_final_snapshot = false` "
                        "with a `final_snapshot_identifier`.")
        if t in ("aws_s3_bucket", "google_storage_bucket"):
            tips.append("Enable versioning and keep `force_destroy = false`.")
        return [Finding("data-loss", rc["address"],
                        f"{t} will be {verb}; stored data may be lost{forced}{nosnap}",
                        severity=HIGH, suggestions=tips)]
    if replace:
        tips = []
        if why:
            tips.append(f"`{why}` forces a new resource; check whether that change is really needed.")
        if actions[0] == "delete":
            tips.append("Add `lifecycle { create_before_destroy = true }` so the new one "
                        "exists before the old one is removed.")
        return [Finding("replace", rc["address"], f"resource will be {verb}{forced}",
                        severity=MEDIUM, suggestions=tips)]
    return [Finding("destroy", rc["address"], f"resource will be {verb}", severity=MEDIUM,
                    suggestions=["If this is a rename or refactor, use a `moved` block "
                                 "instead of destroy + create."])]


def _open(cidrs):
    return sorted(set(c for c in (cidrs or []) if c) & OPEN_CIDRS)


def _port_range(rule):
    lo, hi = rule.get("from_port"), rule.get("to_port")
    proto = rule.get("protocol", rule.get("ip_protocol"))
    if str(proto) == "-1" or (lo == 0 and hi in (0, 65535)):
        return "all ports"
    return f"port {lo}" if lo == hi else f"ports {lo}-{hi}"


def _ingress_tips(ports):
    tips = ["Restrict the source to known CIDRs (office/VPN) or another security group."]
    if ports in ("port 22", "port 3389", "all ports"):
        tips.append("For admin access use SSM Session Manager / a bastion over VPN "
                    "instead of an open SSH/RDP port.")
    return tips


def check_open_ingress(rc):
    after = _after(rc)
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
                    f"ingress from {', '.join(c)} on {ports}",
                    severity=HIGH, suggestions=_ingress_tips(ports))
            for c, ports in found]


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


IAM_TIPS = ["List only the actions this role really uses (check CloudTrail / IAM Access "
            "Analyzer for last-used actions).",
            "Scope `Resource` to specific ARNs instead of \"*\"."]


def check_iam_wildcards(rc):
    findings = []
    for key, doc in _policy_docs(_after(rc)):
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
                    f"{key} allows Action {', '.join(map(repr, actions))}{on}{sid}",
                    severity=HIGH, suggestions=IAM_TIPS))
            if "NotAction" in stmt:
                findings.append(Finding(
                    "iam-wildcard", rc["address"],
                    f"{key} uses Allow + NotAction (grants everything else){sid}",
                    severity=HIGH, suggestions=["Replace NotAction with an explicit Action list."]))
            principal = stmt.get("Principal")
            if principal == "*" or (isinstance(principal, dict)
                                    and "*" in _as_list(principal.get("AWS"))):
                findings.append(Finding(
                    "iam-wildcard", rc["address"],
                    f"{key} allows Principal \"*\" (anyone){sid}",
                    severity=HIGH,
                    suggestions=["Name the accounts/roles that need access, or add a "
                                 "Condition (aws:SourceVpce, aws:PrincipalOrgID)."]))
    return findings


def check_guard_removed(rc):
    """A safety guard is switched off: the next plan can delete without resistance."""
    if "update" not in _actions(rc):
        return []
    before, after = _before(rc), _after(rc)
    findings = []
    for attr, on_value in GUARDS:
        if attr in before and attr in after and before[attr] == on_value and after[attr] != on_value:
            findings.append(Finding(
                "guard-removed", rc["address"],
                f"`{attr}` changes {json.dumps(before[attr])} -> {json.dumps(after[attr])}; this resource loses "
                "its protection against deletion",
                severity=HIGH,
                suggestions=[f"Keep `{attr} = {json.dumps(on_value)}` unless a reviewed "
                             "decommission is planned, and then change it in a separate, "
                             "approved change."]))
    return findings


RISK_CHECKS = [check_destroy, check_open_ingress, check_iam_wildcards, check_guard_removed]


# --- forecasts ---------------------------------------------------------------

def forecast_replace(rc):
    if not _is_replace(rc):
        return []
    out = []
    t = rc["type"]
    if t in ENDPOINT_TYPES:
        out.append(Finding(
            "endpoint-change", rc["address"],
            f"re-creation gives it a new {ENDPOINT_TYPES[t]}; DNS records, allowlists, app "
            "configs and other stacks pointing at the old value will break",
            severity=MEDIUM, kind="forecast",
            suggestions=["Put a stable name in front (Route 53 alias, Elastic IP, internal DNS) "
                         "and update consumers in the same change."]))
    if _actions(rc)[0] == "delete":
        out.append(Finding(
            "downtime", rc["address"],
            "the old resource is destroyed before the new one exists; expect an outage window",
            severity=MEDIUM, kind="forecast",
            suggestions=["Use `lifecycle { create_before_destroy = true }` or a blue/green rollout."]))
    return out


def forecast_cost(rc):
    if "update" not in _actions(rc):
        return []
    before, after = _before(rc), _after(rc)
    out = []
    for attr in SIZE_ATTRS:
        b, a = before.get(attr), after.get(attr)
        rb, ra = size_rank(b), size_rank(a)
        if b != a and rb is not None and ra is not None and ra > rb:
            out.append(Finding(
                "cost-jump", rc["address"],
                f"`{attr}` grows {b} -> {a}; expect a higher monthly bill",
                severity=INFO, kind="forecast",
                suggestions=["Run Infracost (or your cloud's pricing calculator) on this plan "
                             "and confirm the budget owner agrees."]))
    for attr in CAPACITY_ATTRS:
        b, a = before.get(attr), after.get(attr)
        if isinstance(b, int) and isinstance(a, int) and not isinstance(b, bool):
            if b > 0 and a >= 2 * b:
                out.append(Finding(
                    "cost-jump", rc["address"],
                    f"`{attr}` grows {b} -> {a} (x{a / b:.1f}); cost scales with it",
                    severity=INFO, kind="forecast",
                    suggestions=["Check whether autoscaling should handle this instead of a "
                                 "fixed bump."]))
            elif b > 0 and a == 0:
                out.append(Finding(
                    "scale-to-zero", rc["address"],
                    f"`{attr}` drops {b} -> 0; the service stops serving traffic",
                    severity=MEDIUM, kind="forecast",
                    suggestions=["Make sure traffic is drained/redirected first, or scale down "
                                 "in steps."]))
    return out


def forecast_expiry(rc):
    if "create" not in _actions(rc) and "update" not in _actions(rc):
        return []
    after = _after(rc)
    t = rc["type"]
    out = []
    if t in ("tls_self_signed_cert", "tls_locally_signed_cert"):
        hours = after.get("validity_period_hours")
        if isinstance(hours, (int, float)) and hours < 30 * 24:
            out.append(Finding(
                "cert-expiry", rc["address"],
                f"certificate is valid for only {hours / 24:.0f} day(s); it will expire soon "
                "after apply",
                severity=MEDIUM, kind="forecast",
                suggestions=["Set `early_renewal_hours` and a longer `validity_period_hours`, "
                             "or use a managed certificate (ACM / cert-manager)."]))
    if t == "aws_iam_access_key" and "create" in _actions(rc):
        out.append(Finding(
            "static-credential", rc["address"],
            "creates a long-lived access key; it will need rotation and can leak via state",
            severity=INFO, kind="forecast",
            suggestions=["Prefer OIDC / IAM roles for CI and workloads instead of static keys."]))
    return out


FORECASTS = [forecast_replace, forecast_cost, forecast_expiry]


def forecast_renames(changes):
    """A delete and a create of the same type in one plan often means a rename."""
    deletes = defaultdict(list)
    creates = defaultdict(list)
    for rc in changes:
        a = _actions(rc)
        if a == ["delete"]:
            deletes[rc["type"]].append(rc["address"])
        elif a == ["create"]:
            creates[rc["type"]].append(rc["address"])
    out = []
    for t, dels in deletes.items():
        if len(dels) == 1 and len(creates.get(t, [])) == 1:
            old, new = dels[0], creates[t][0]
            out.append(Finding(
                "possible-rename", old,
                f"{old} is deleted while {new} (same type) is created; this looks like a rename",
                severity=MEDIUM, kind="forecast",
                suggestions=[f"Use `moved {{ from = {base_address(old)}  to = {base_address(new)} }}` "
                             "to keep the existing resource instead of re-creating it."]))
    return out


def forecast_drift(plan):
    out = []
    for rc in plan.get("resource_drift") or []:
        a = _actions(rc)
        if "delete" in a:
            msg = "was deleted outside Terraform; this apply will re-create it"
        elif "update" in a:
            msg = "was changed outside Terraform; this apply will overwrite those manual changes"
        else:
            continue
        out.append(Finding(
            "drift", rc.get("address", "?"), msg, severity=MEDIUM, kind="forecast",
            suggestions=["Find out who changed it and why (CloudTrail / activity log) before "
                         "reverting; if the change was intended, put it into code first."]))
    return out


# --- driver ------------------------------------------------------------------

def evaluate(plan, ignore=()):
    """Return (findings, number_of_changes) for a parsed plan dict."""
    if not isinstance(plan, dict) or ("resource_changes" not in plan and "format_version" not in plan):
        raise ValueError("not a Terraform plan JSON (use `terraform show -json <planfile>`)")
    ignore = set(ignore)
    graph = build_graph(plan)
    findings, changes, active = [], 0, []
    for rc in plan.get("resource_changes") or []:
        if rc.get("mode") == "data":
            continue
        actions = _actions(rc)
        if actions in (["no-op"], ["read"]) or not actions:
            continue
        changes += 1
        if rc["address"] in ignore or base_address(rc["address"]) in ignore:
            continue
        active.append(rc)
        for check in RISK_CHECKS + FORECASTS:
            findings.extend(check(rc))
    findings.extend(f for f in forecast_renames(active))
    findings.extend(f for f in forecast_drift(plan) if f.address not in ignore)

    for f in findings:
        if f.rule in ("data-loss", "destroy", "replace", "endpoint-change", "downtime",
                      "scale-to-zero", "guard-removed"):
            f.blast = blast_radius(graph, f.address)
        # A destroy that other resources depend on is a real outage, not a tidy-up.
        if f.rule in ("destroy", "replace") and f.blast:
            f.severity = HIGH
    findings.sort(key=lambda f: (f.kind != "risk", SEVERITY_ORDER[f.severity], f.address))
    return findings, changes


def failing(findings, fail_on=HIGH):
    if fail_on == "none":
        return []
    limit = SEVERITY_ORDER[fail_on]
    return [f for f in findings if SEVERITY_ORDER[f.severity] <= limit]


def _blast_text(blast, max_items=5):
    shown = ", ".join(blast[:max_items])
    more = f" (+{len(blast) - max_items} more)" if len(blast) > max_items else ""
    return f"{len(blast)} dependent(s): {shown}{more}"


def render_text(findings, changes, fail_on=HIGH):
    bad = failing(findings, fail_on)
    status = "FAIL" if bad else "PASS"
    if not findings:
        return f"infra-foresight: PASS - {changes} resource change(s), nothing risky found"
    risks = [f for f in findings if f.kind == "risk"]
    fcs = [f for f in findings if f.kind == "forecast"]
    lines = [f"infra-foresight: {status} - {len(risks)} risk(s), {len(fcs)} forecast(s) "
             f"in {changes} resource change(s)"]
    for title, group in (("RISKS - what breaks", risks), ("FORESIGHT - what happens next", fcs)):
        if not group:
            continue
        lines += ["", title]
        width = max(len(f.rule) for f in group)
        for f in group:
            lines.append(f"  {f.severity.upper():6} [{f.rule.ljust(width)}]  {f.address}")
            pad = " " * 9
            lines.append(f"{pad}-> {f.reason}")
            if f.blast:
                lines.append(f"{pad}   blast radius: {_blast_text(f.blast)}")
            for tip in f.suggestions:
                lines.append(f"{pad}   safer: {tip}")
    lines.append("")
    if bad:
        lines.append(f"Blocked by {len(bad)} finding(s) at '{fail_on}' or above. To accept an "
                     "intentional change, rerun with --ignore <address>.")
    return "\n".join(lines)


def render_markdown(findings, changes, fail_on=HIGH):
    bad = failing(findings, fail_on)
    icon = {HIGH: "🔴", MEDIUM: "🟠", INFO: "🔵"}
    head = "❌ **FAIL**" if bad else "✅ **PASS**"
    lines = [f"### infra-foresight: {head}", "",
             f"{changes} resource change(s) analysed."]
    if not findings:
        lines.append("\nNothing risky found.")
        return "\n".join(lines)
    for title, kind in (("What breaks", "risk"), ("What happens next", "forecast")):
        group = [f for f in findings if f.kind == kind]
        if not group:
            continue
        lines += ["", f"#### {title}", "",
                  "| | Rule | Resource | Why | Blast radius | Safer way |",
                  "|---|---|---|---|---|---|"]
        for f in group:
            blast = _blast_text(f.blast) if f.blast else "-"
            tips = "<br>".join(f.suggestions) or "-"
            cells = [icon[f.severity], f"`{f.rule}`", f"`{f.address}`", f.reason, blast, tips]
            lines.append("| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |")
    return "\n".join(lines)


def render_json(findings, changes, fail_on=HIGH):
    return json.dumps({"tool": "infra-foresight", "version": __version__,
                       "status": "fail" if failing(findings, fail_on) else "pass",
                       "changes": changes,
                       "findings": [f.to_dict() for f in findings]}, indent=2)


AGENT_INSTRUCTIONS = {
    "block": "Do NOT run `terraform apply`. Fix each item in `block` (see `fix`), re-plan and "
             "re-check. If a change is intentional, stop and ask a human to approve it; they can "
             "accept it with `--ignore <address>`.",
    "review": "Safe to apply only after a human has seen the items in `review`. Summarise them "
              "for the approver; do not ignore them on your own.",
    "proceed": "No risky changes found. You may run `terraform apply` on this exact plan.",
}


def agent_verdict(findings, changes, fail_on=HIGH):
    """A compact, machine-first verdict for an AI agent that is about to run `apply`.

    verdict: "block"   - findings at or above --fail-on; the agent must not apply
             "review"  - medium/high findings below the threshold; a human should look
             "proceed" - nothing risky (info-level notes at most)
    """
    bad = failing(findings, fail_on)
    bad_ids = set(id(f) for f in bad)
    review = [f for f in findings if id(f) not in bad_ids and f.severity != INFO]
    notes = [f for f in findings if id(f) not in bad_ids and f.severity == INFO]
    verdict = "block" if bad else ("review" if review else "proceed")

    def item(f):
        d = {"address": f.address, "rule": f.rule, "severity": f.severity, "why": f.reason}
        if f.suggestions:
            d["fix"] = f.suggestions[0]
        if f.blast:
            d["blast"] = len(f.blast)
            d["affects"] = f.blast[:3]
        return d

    return {
        "tool": "infra-foresight", "version": __version__,
        "verdict": verdict,
        "safe_to_apply": verdict == "proceed",
        "summary": f"{len(bad)} blocking, {len(review)} to review, {len(notes)} note(s) "
                   f"in {changes} change(s)",
        "instruction": AGENT_INSTRUCTIONS[verdict],
        "block": [item(f) for f in bad],
        "review": [item(f) for f in review],
        "notes": [f"{f.address}: {f.reason}" for f in notes],
    }


def render_agent(findings, changes, fail_on=HIGH):
    return json.dumps(agent_verdict(findings, changes, fail_on), separators=(",", ":"),
                      ensure_ascii=False)


RENDERERS = {"text": render_text, "markdown": render_markdown, "json": render_json,
             "agent": render_agent}


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="infra-foresight",
        description="Show what a Terraform plan (terraform show -json) will break, the "
                    "safer way to do it, and what happens next.")
    parser.add_argument("plan", help="path to plan JSON, or - for stdin")
    parser.add_argument("--ignore", action="append", default=[], metavar="ADDRESS",
                        help="resource address to skip (repeatable)")
    parser.add_argument("--format", choices=sorted(RENDERERS), default="text")
    parser.add_argument("--fail-on", choices=[HIGH, MEDIUM, "none"], default=HIGH,
                        help="lowest severity that fails the run (default: high)")
    parser.add_argument("--version", action="version", version=f"infra-foresight {__version__}")
    args = parser.parse_args(argv)

    try:
        if args.plan == "-":
            plan = json.load(sys.stdin)
        else:
            with open(args.plan, encoding="utf-8") as fh:
                plan = json.load(fh)
        findings, changes = evaluate(plan, ignore=set(args.ignore))
    except (OSError, ValueError) as exc:  # JSONDecodeError is a ValueError
        print(f"infra-foresight: ERROR - {exc}", file=sys.stderr)
        return 2

    print(RENDERERS[args.format](findings, changes, args.fail_on))
    return 1 if failing(findings, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
