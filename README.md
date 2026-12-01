# CloudGuard — serverless AWS misconfiguration scanner

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Fhionnghaile/cloudguard/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Fhionnghaile/cloudguard)

<!-- at-a-glance -->
> **Catches an insecure cloud resource the moment it appears.**  
> **Result:** 9 tests (6 against moto, mocked AWS; 3 on S3's public-or-not verdict) — the whole scanner proven end-to-end with no account or bill — and on real AWS (30 Nov 2026) a risky bucket was recorded 58 s after it appeared, on a 1-minute schedule.  
> **Reproduce:** `pytest -q`  
> ![CI](https://github.com/fhionnghaile/cloudguard/actions/workflows/ci.yml/badge.svg) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Fhionnghaile/cloudguard/badge)](https://scorecard.dev/viewer/?uri=github.com/Fhionnghaile/cloudguard)
>
> **What this is worth:** Shrinks the window between 'someone opened an S3 bucket' and 'we knew' to under an hour (an hourly scheduled scan), with safe fixes applied automatically.


Event-driven scanner: **EventBridge → Lambda → DynamoDB**, dashboarded, auto-remediating a *safe*
subset — **all Terraform, all least-privilege**. The scanner is **read-only** (AWS-managed
`SecurityAudit`); it only *writes* to its own findings table.

## Architecture
See [`docs/architecture.mmd`](docs/architecture.mmd).
```
EventBridge (1h) → Scanner Lambda → [read-only AWS APIs]
                        │ reconcile
                        ▼
                   DynamoDB (single table, GSI1 by severity, GSI2 by resource, TTL on resolved)
                        └→ Read API (API GW + Lambda) → Dashboard
```

## The checks
| id | severity | detects |
|---|---|---|
| `s3-public` | critical | bucket actually public: a public ACL grant, or a policy S3 itself rates public |
| `s3-wildcard-policy` | medium | Block Public Access off and a `Principal:*` policy that conditions keep non-public (one edit from public) |
| `sg-open-admin` | high | SG allows `0.0.0.0/0` to 22 / 3389 / 3306 / 5432 |
| `iam-wildcard` | high | customer policy with `Action:"*"` **and** `Resource:"*"` |
| `ebs-unencrypted` | medium | EBS volume not encrypted |
| `rds-public` | high | RDS instance publicly accessible |
| `cloudtrail-off` | high | no multi-region CloudTrail logging |

Each `Check.run(session)` is read-only, returns current violations, and **raises on failure** (never a
partial list) — a check that raises is skipped, not reconciled.

## DynamoDB single-table design
**Access patterns:** open findings per account · findings per resource · findings by severity · a
finding's history · auto-expire resolved.

| | value |
|---|---|
| PK / SK | `ACCT#<acct>` / `FINDING#<check>#<resource>` |
| GSI1 (by severity) | `ACCT#<acct>#<status>` / `SEV#<rank>#<first_seen>` |
| GSI2 (by resource) | `RES#<resource>` / `FINDING#<check>` |
| TTL | `ttl` set only when `status=resolved` (now + 30d) |

Reconcile preserves `first_seen`, refreshes `last_seen`, and resolves findings that are gone.

## Test it (no AWS account needed)
The whole scanner is tested against **moto** (mocked AWS):
```bash
pip install -e ".[dev]" && PYTHONPATH=src pytest -q   # 9 passed
```
Seeds real misconfigs in a mock account and asserts each check fires (and clean resources don't).

## Deploy it
```bash
cd terraform && terraform init && terraform apply
```
Least-privilege IAM: `SecurityAudit` (read) + write to **only** the findings table. Deploy into a
**sandbox account seeded with deliberate misconfigs** — never real data, especially for screenshots.

## Real-AWS test run (30 Nov 2026)
Run from AWS CloudShell in a dedicated sandbox account (an AWS Organization member account with guardrail SCPs, a budget alarm and no long-lived credentials), region us-east-2. Every resource was destroyed afterwards and a leftovers check came back empty.

| Test | Result |
|---|---|
| Deploy | `terraform apply`: 9 resources in 37 s (DynamoDB with PITR + SSE, Lambda python3.12, EventBridge schedule, IAM `SecurityAudit` role, log group) |
| Smoke scan | Scanner invoked once: HTTP 200, no function error, one finding recorded in the table; `terraform destroy`: 9 destroyed |
| Detection timing | With the schedule set to `rate(1 minute)` (test copy only), a bucket made risky (bucket Block Public Access off + an `Allow` to `Principal:*`) was **recorded 58 s** after the change, and **marked resolved 58 s** after the fix |

What the timing does and doesn't show: 58 s is set by the 1-minute test schedule. With the default
hourly schedule, expect detection within about an hour.

Found by this run, and fixed (1 Dec 2026): the test bucket's policy was restricted to the sandbox account by an
`aws:PrincipalAccount` condition, so S3 itself rated it **not public** (`IsPublic: False`), yet the old `s3-public`
check flagged it as critical because it ignored policy conditions. `s3-public` now takes S3's own
`GetBucketPolicyStatus` verdict (falling back to "public unless every wildcard grant is conditioned" if that call is
unavailable), and a new medium-severity check, `s3-wildcard-policy`, reports the restricted-but-risky case instead.
Three new tests cover the three paths. Re-run on real AWS the same day: the same condition-restricted bucket was reported as medium
`s3-wildcard-policy` in 52 s and resolved 58 s after the fix, and was **not** raised as critical `s3-public`.

## License
MIT.

## Key decisions

- Event-driven (EventBridge→Lambda→DynamoDB), so findings arrive within the hour (hourly schedule), not after a quarterly audit.
- Single-table DynamoDB modelled around the access patterns, with a TTL for ageing findings.
- Reconciliation closes fixed findings instead of re-alerting — signal over noise.

## Scope & limits

- Seven checks as a reference set; a production deployment grows the catalogue.
- AWS-specific — the pattern ports but the checks don't.

