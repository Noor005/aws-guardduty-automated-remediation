# AWS GuardDuty Automated Remediation

[![Security Automation Checks](https://github.com/Noor005/aws-guardduty-automated-remediation/actions/workflows/security-check.yml/badge.svg)](https://github.com/Noor005/aws-guardduty-automated-remediation/actions/workflows/security-check.yml)

This cloud security project uses Amazon GuardDuty, EventBridge, AWS Lambda, Python, SNS, CloudTrail, and Terraform to detect and respond to high-severity EC2 security findings.

The remediation function places an affected EC2 instance into a quarantine security group, preserves its original security-group IDs in tags, records the action through CloudTrail, and publishes an SNS notification.

## Architecture

`GuardDuty finding` → `EventBridge rule` → `Python Lambda` → `EC2 quarantine` → `SNS notification`

CloudTrail records the remediation API activity in an encrypted, versioned, and private S3 bucket.

## Automated response workflow

1. GuardDuty publishes an EC2 finding.
2. EventBridge filters for:
   - severity of `7.0` or higher
   - `UnauthorizedAccess:EC2/` finding types
   - resources identified as EC2 instances
3. Lambda extracts the severity, finding type, and instance ID.
4. Findings below the threshold are ignored.
5. In dry-run mode, Lambda reports the intended action without changing AWS resources.
6. In active mode, Lambda:
   - records the original security groups as an EC2 tag
   - replaces them with the quarantine security group
   - marks the instance as quarantined
   - publishes an SNS notification
7. CloudTrail provides an audit record of the response.

## Security controls

| Control | Implementation |
|---|---|
| Severity filtering | Only findings at or above the configured threshold are processed |
| Finding-type filtering | EventBridge accepts unauthorized-access EC2 findings |
| Safe deployment | `DRY_RUN=true` is the default |
| Network isolation | Quarantine security group contains no inbound or outbound rules |
| Evidence preservation | Original security-group IDs are stored as an EC2 tag |
| Least privilege | Lambda receives only the API permissions required for remediation |
| Notifications | SNS publishes remediation details |
| Audit logging | CloudTrail records management events |
| Log protection | CloudTrail S3 bucket uses encryption, versioning, and Block Public Access |
| Concurrency control | Lambda reserved concurrency limits simultaneous executions |

## Python tests

The project includes automated tests for:

- high-severity findings in safe dry-run mode
- active quarantine behavior using fake AWS clients
- low-severity findings that must be ignored
- SNS notification behavior
- preservation of original security-group information

Run the tests locally:

```bash
python3 -m unittest discover -s tests -v

```

## Terraform validation

```bash
terraform -chdir=terraform init -backend=false
terraform fmt -check -recursive terraform
terraform -chdir=terraform validate
```

## Continuous integration

GitHub Actions automatically:

- runs the Python unit tests
- scans the Lambda code with Bandit
- checks Terraform formatting
- initializes Terraform without a backend
- validates the Terraform configuration

## Repository structure

```text
.
├── .github/workflows/security-check.yml
├── events/sample-guardduty-finding.json
├── lambda/remediate.py
├── terraform/
│   ├── .terraform.lock.hcl
│   ├── main.tf
│   ├── outputs.tf
│   └── variables.tf
├── tests/test_remediate.py
└── README.md
```

## Current status

The Python unit tests pass and the Terraform configuration validates locally. AWS deployment remains in safe dry-run mode until the infrastructure plan is reviewed.

## Cost and cleanup

GuardDuty, CloudTrail log storage, SNS, Lambda, and other AWS services may generate charges. The infrastructure should be destroyed after portfolio testing:

```bash
terraform -chdir=terraform destroy
```

## AWS account compatibility

GuardDuty creation is disabled by default so the project can be validated on AWS Free account plans that do not support GuardDuty. The included sample event and automated tests demonstrate the remediation workflow without changing AWS resources.

On an account with advanced AWS features, GuardDuty can be included by setting `enable_guardduty = true` after reviewing service costs. The Lambda function remains in safe dry-run mode by default.
