# infra-foresight

**See what a Terraform plan will break — before you apply it.**

AI agents and busy humans both ship infrastructure changes fast. Speed isn't
trust. `infra-foresight` reads a Terraform plan (`terraform show -json`) and,
for every risky change, answers three questions:

| | Question | Example |
|---|---|---|
| 1 | **What breaks?** — the risk *and its blast radius* | the DB is replaced → `aws_ssm_parameter.db_url`, `module.billing` and `output.db_endpoint` depend on it |
| 2 | **What's the safer way?** — a concrete alternative | snapshot first, `create_before_destroy`, a `moved` block instead of delete + create |
| 3 | **What happens next?** — a forecast | the load balancer gets a new DNS name, a 7-day cert expires, a node group costs 2.7× more |

It is a single dependency-free Python file, so it drops into any CI pipeline —
or in front of an AI agent's `terraform apply` as a gate.

## Quick start

```bash
pip install "git+https://github.com/moostoopha/infra-foresight.git"

terraform plan -out=tfplan
terraform show -json tfplan > plan.json

infra-foresight plan.json                     # human-readable report
infra-foresight plan.json --format markdown   # for a PR comment
infra-foresight plan.json --format json       # full report for bots
infra-foresight plan.json --format agent      # one-line verdict for an AI agent
terraform show -json tfplan | infra-foresight -   # stdin works too
```

Exit codes: `0` PASS · `1` FAIL · `2` unreadable / not a plan.
By default only **high** severity fails the run; use `--fail-on medium` to be
stricter or `--fail-on none` to only report.

## Example

`infra-foresight samples/foresight.json` (shortened):

```
infra-foresight: FAIL - 5 risk(s), 9 forecast(s) in 9 resource change(s)

RISKS - what breaks
  HIGH   [data-loss    ]  aws_db_instance.orders
         -> aws_db_instance will be REPLACED (destroy + create); stored data may be lost;
            replacement forced by change to `engine_version`; skip_final_snapshot = true,
            so NO final snapshot will be taken
            blast radius: 3 dependent(s): aws_ssm_parameter.db_url, output.db_endpoint, module.billing
            safer: Take a snapshot/backup of aws_db_instance.orders before applying.
            safer: Avoid changing `engine_version` if you can; it can't be updated in place.
  HIGH   [guard-removed]  aws_s3_bucket.invoices
         -> `force_destroy` changes false -> true; this resource loses its protection against deletion

FORESIGHT - what happens next
  MEDIUM [endpoint-change]  aws_lb.public
         -> re-creation gives it a new DNS name; DNS records, allowlists, app configs and
            other stacks pointing at the old value will break
            blast radius: 2 dependent(s): aws_lb_listener.https, aws_route53_record.api
  MEDIUM [possible-rename]  aws_instance.legacy_api
            safer: Use `moved { from = aws_instance.legacy_api  to = aws_instance.api }` ...
  INFO   [cost-jump      ]  aws_eks_node_group.workers
         -> `desired_size` grows 3 -> 8 (x2.7); cost scales with it
```

## Agent mode

Put `infra-foresight` between an AI agent and `terraform apply`.
`--format agent` prints a single line of JSON that an agent can act on without
parsing a report:

```bash
infra-foresight plan.json --format agent
```

```json
{"tool":"infra-foresight","version":"0.2.0","verdict":"block","safe_to_apply":false,
 "summary":"4 blocking, 8 to review, 2 note(s) in 9 change(s)",
 "instruction":"Do NOT run `terraform apply`. Fix each item in `block` (see `fix`), re-plan and re-check. ...",
 "block":[{"address":"aws_db_instance.orders","rule":"data-loss","severity":"high",
           "why":"aws_db_instance will be REPLACED ...","fix":"Take a snapshot/backup of aws_db_instance.orders before applying.",
           "blast":3,"affects":["aws_ssm_parameter.db_url","output.db_endpoint","module.billing"]}],
 "review":[...],"notes":[...]}
```

| `verdict` | Meaning | Exit code |
|---|---|---|
| `block` | findings at or above `--fail-on`; the agent must not apply | 1 |
| `review` | medium/high findings below the threshold; a human should look first | 0 |
| `proceed` | nothing risky (info notes at most); `safe_to_apply` is `true` | 0 |

Each item carries only the first fix and up to three affected dependents, to
keep the agent's context small. Use `--format json` for the full report.

## What it checks

### Risks — what breaks

| Rule | Severity | Flags |
|---|---|---|
| `data-loss` | high | a database / storage / volume resource (RDS, S3, DynamoDB, EBS, GCS, Cloud SQL, Azure storage, PVCs, …) is deleted or replaced; warns when no final snapshot will be taken |
| `destroy` / `replace` | medium → **high if anything depends on it** | a resource is deleted or re-created, with the attribute that forced the replacement |
| `guard-removed` | high | a safety guard is switched off: `deletion_protection`, `force_destroy`, `skip_final_snapshot`, `disable_api_termination`, … |
| `open-ingress` | high | security group ingress from `0.0.0.0/0` or `::/0` |
| `iam-wildcard` | high | `Allow` with `Action: "*"` / `"svc:*"`, `NotAction`, or `Principal: "*"` |

### Foresight — what happens next

| Rule | Predicts |
|---|---|
| `endpoint-change` | a re-created LB / instance / DB / EIP / NAT gateway gets a new IP or hostname; consumers outside Terraform break |
| `downtime` | destroy-before-create replacement → an outage window |
| `possible-rename` | a delete + create of the same type that is probably a rename → suggests a `moved` block |
| `drift` | resources changed outside Terraform that this apply will overwrite or re-create |
| `cert-expiry` | TLS certificates valid for under 30 days |
| `static-credential` | new long-lived IAM access keys |
| `cost-jump` | bigger instance/node sizes, or capacity growing 2× or more |
| `scale-to-zero` | capacity dropping to 0 |

### Blast radius

Dependents are found from the plan itself: references in the `configuration`
block (resources, module inputs, outputs) and `depends_on` in the prior state.
Run `terraform show -json` on a saved plan file so this data is included.

## CI

[`.github/workflows/infra-foresight.yml`](.github/workflows/infra-foresight.yml)
runs `terraform plan`, posts the Markdown report as a sticky PR comment and in
the job summary, and fails the build on high-risk changes. Keep
`terraform_wrapper: false` on `setup-terraform` so the JSON output is clean.

### Accepting an intentional change

```bash
infra-foresight plan.json --ignore aws_instance.worker --ignore aws_lambda_function.cron
```

`--ignore` skips **all** checks for that address, so use it per reviewed change.

## How it fits with other tools

Static scanners (Checkov, tfsec/Trivy) and policy engines (OPA/Conftest) check
your *code* against rules. Cost tools (Infracost) price a plan.
`infra-foresight` looks at the *change* you are about to make: what it touches,
who depends on it, the safer way to do it, and what it will cause next. Run it
alongside them.

## Development

```bash
python3 -m unittest discover -s tests -v
python3 infra_foresight.py samples/safe.json        # PASS
python3 infra_foresight.py samples/risky.json       # FAIL
python3 infra_foresight.py samples/foresight.json   # FAIL, shows every rule
```

Requires Python 3.10+; no third-party packages.

## Limitations

- Ingress and IAM checks cover AWS resources and AWS-style JSON policies.
  Destroy/replace, blast radius and drift work for any provider.
- Values only known after apply (e.g. a policy built from computed ARNs) can't
  be inspected.
- Size comparisons for `cost-jump` are heuristic; use Infracost for real prices.
- Rule lists (`STATEFUL_TYPES`, `ENDPOINT_TYPES`, `GUARDS`) live at the top of
  `infra_foresight.py`; extend them for your stack.
