# plangate

A small, dependency-free Python CLI that reads a Terraform plan as JSON and
**fails** when it contains changes you don't want slipping into production.

| Rule           | Flags                                                                  |
|----------------|------------------------------------------------------------------------|
| `destroy`      | a resource will be deleted                                             |
| `replace`      | a resource will be destroyed and re-created                            |
| `data-loss`    | a database / storage resource (RDS, S3, DynamoDB, EBS, GCS, …) is deleted or replaced |
| `open-ingress` | security group ingress from `0.0.0.0/0` or `::/0`                       |
| `iam-wildcard` | `Allow` statements with `Action: "*"` / `"svc:*"`, `NotAction`, or `Principal: "*"` |

Exit codes: `0` PASS · `1` FAIL · `2` unreadable / not a plan.

## Usage

```bash
terraform plan -out=tfplan
terraform show -json tfplan > plan.json

python3 plangate.py plan.json          # or `plangate plan.json` once installed
terraform show -json tfplan | python3 plangate.py -   # stdin works too
```

Example output (`samples/risky.json`):

```
plangate: FAIL - 8 issue(s) in 8 resource change(s)

  [data-loss   ]  aws_db_instance.main
                   -> aws_db_instance will be DESTROYED; stored data may be lost
  [replace     ]  aws_instance.worker
                   -> resource will be REPLACED (destroy + create)
  [open-ingress]  aws_security_group.bastion
                   -> ingress from 0.0.0.0/0, ::/0 on port 22
  [iam-wildcard]  aws_iam_policy.ci
                   -> policy allows Action '*' on Resource "*" (Sid Admin)
  ...
```

### Accepting an intentional change

```bash
plangate plan.json --ignore aws_instance.worker --ignore aws_lambda_function.cron
```

`--ignore` skips **all** checks for that address, so use it per reviewed change.

## Install

```bash
pip install .            # provides the `plangate` command
```

Requires Python 3.8+; no third-party packages.

## CI

See [`.github/workflows/plangate.yml`](.github/workflows/plangate.yml) for a
GitHub Actions job that runs `terraform plan`, exports JSON, and fails the
build on risky changes. Set `terraform_wrapper: false` on `setup-terraform` so
the JSON output isn't polluted.

## Development

```bash
python3 -m unittest discover -s tests -v
python3 plangate.py samples/safe.json    # PASS
python3 plangate.py samples/risky.json   # FAIL
```

## Limitations

- Checks AWS security group resources (`aws_security_group`,
  `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule`) and
  AWS-style JSON policies. Destroy/replace checks work for any provider.
- Values only known after apply (e.g. a policy built from computed ARNs) can't
  be inspected.
- The stateful-type list lives in `STATEFUL_TYPES` in `plangate.py`; extend it
  for your stack.
