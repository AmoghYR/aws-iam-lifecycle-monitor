# AWS IAM Access Key Rotation Runbook

## Purpose
This runbook defines the standard, zero-downtime procedure for rotating IAM access keys flagged as **WARNING**, **CRITICAL**, **OVERDUE**, or **UNUSED** by the IAM Lifecycle Monitor.

> **Security Policy:** Never automatically delete or deactivate production access keys without owner approval and dependency verification.

---

## Step-by-Step Rotation Procedure

### 1. Identify Owner & Dependencies
- Review the SNS alert or daily compliance report in S3 (`reports/YYYY/MM/DD/`).
- Confirm the responsible team using the `Owner`, `Application`, and `Environment` tags.
- Identify all applications, CI/CD pipelines, or scripts using the flagged `AccessKeyId`.

### 2. Create a New Access Key
- Navigate to **IAM Console → Users → [Target User] → Security credentials**.
- Click **Create access key** (IAM allows up to 2 active keys per user for zero-downtime rotation).
- Store the new credentials securely in AWS Secrets Manager, Parameter Store, or the target application's secret vault.

### 3. Update & Validate Dependent Applications
- Update all applications/pipelines to use the **new** Access Key ID and Secret Access Key.
- Monitor application logs and AWS CloudTrail to verify traffic is succeeding with the new key.

### 4. Deactivate the Old Access Key (Soak Period)
- In **IAM Console → Security credentials**, set the **old** access key status to **Inactive**.
- Wait 24–48 hours to confirm no hidden services break. *(If an issue occurs, you can immediately reactivate the old key.)*

### 5. Delete the Old Access Key
- Once the soak period passes with no errors, permanently **Delete** the old access key.
- On the next daily run, the IAM Lifecycle Monitor will automatically detect the retired key, log a `ROTATION_COMPLETED` event in DynamoDB, and clear the compliance violation.

---

## Handling Approved Exceptions
If a legacy system cannot rotate within 90 days:
1. Obtain written security approval.
2. Apply the following tags to the IAM user:
   - `IAMRotationException`: `true`
   - `ExceptionReason`: `<Documented business reason>`
   - `ExceptionOwner`: `<Accountable owner>`
   - `ExceptionReviewDate`: `YYYY-MM-DD`
3. Review and renew or remediate before the `ExceptionReviewDate` expires.
