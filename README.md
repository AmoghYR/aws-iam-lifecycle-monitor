
# AWS Automated IAM Access Key Lifecycle Monitoring, Rotation Compliance & Security Governance Framework

A production-oriented AWS security governance solution that discovers IAM users and access keys, evaluates rotation compliance and usage risks, validates ownership tags and approved exceptions, prevents duplicate alerts, tracks rotation history in DynamoDB, and stores encrypted daily CSV/JSON compliance reports in Amazon S3.

## Architecture
- **Compute & Scheduling:** Ubuntu EC2 + Linux Cron (`run_monitor.sh`)
- **Application:** Python 3 + Boto3 (authenticated via EC2 IAM Instance Profile — zero hardcoded credentials)
- **State & Deduplication:** Amazon DynamoDB (`IAMKeyLifecycleHistory`)
- **Alerting & Escalation:** Amazon SNS (`IAM-Lifecycle-Security-Alerts`)
- **Compliance Storage:** Amazon S3 with SSE-S3 encryption (`amogh-iam-security-reports-2027`)

## Rotation & Risk Policy (`config/config.yaml`)
| Key Age | Compliance Status | Risk Level |
| :--- | :--- | :--- |
| 0–59 days | `COMPLIANT` | `LOW` |
| 60–74 days | `WARNING` | `MEDIUM` |
| 75–89 days | `CRITICAL` | `HIGH` |
| 90+ days | `OVERDUE` | `CRITICAL` |

- **Unused / Never-Used Active Keys:** Flagged as `HIGH` risk (unused threshold: 45 days).
- **Mandatory Ownership Tags:** `Owner`, `Environment`, `Application`, `Department`.
- **Safety Guardrail:** Monitoring and alerting only — automatic deactivation, deletion, and rotation are disabled.

## Project Structure
```text
aws-iam-lifecycle-monitor/
├── config/config.yaml          # Rotation thresholds, tags, and AWS resource config
├── src/                        # Modular Python engine (discovery, risk, DynamoDB, SNS, S3)
├── scripts/run_monitor.sh      # Cron execution wrapper
├── tests/test_compliance.py    # Automated pytest suite
├── docs/rotation-runbook.md    # Zero-downtime key rotation runbook
└── reports/daily/              # Generated CSV and JSON compliance reports
