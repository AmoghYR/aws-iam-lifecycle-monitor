import boto3
from botocore.exceptions import ClientError
from src.logger import get_logger

logger = get_logger("notification")

class NotificationManager:
    def __init__(self, config: dict, history_manager):
        self.enabled = config["notification"]["enabled"]
        self.dedup_enabled = config["notification"]["duplicate_prevention"]
        self.topic_arn = config["aws"]["sns_topic_arn"]
        self.sns = boto3.client("sns", region_name=config["aws"]["region"])
        self.history = history_manager

    def _build_signature(self, record: dict) -> str:
        violations = "|".join(sorted(record.get("violations", [])))
        return f"{record['risk_level']}::{record['compliance_status']}::{violations}"

    def notify_if_needed(self, record: dict) -> bool:
        if not self.enabled or not record.get("is_violation"):
            return False

        key_id = record["access_key_id"]
        signature = self._build_signature(record)
        prev = self.history.get_notification_record(key_id)

        if self.dedup_enabled and prev and prev.get("AlertSignature") == signature:
            logger.info(f"Duplicate alert suppressed for {key_id} ({record['username']}).")
            return False

        subject = f"[IAM {record['risk_level']} RISK] {record['username']} ({key_id})"
        message = (
            f"AWS IAM Access Key Security Alert\n"
            f"----------------------------------------\n"
            f"User:              {record['username']}\n"
            f"Access Key ID:     {key_id}\n"
            f"Owner:             {record['owner']}\n"
            f"Environment:       {record['environment']}\n"
            f"Application:       {record['application']}\n"
            f"Key Age:           {record['age_days']} days\n"
            f"Credential State:  {record['credential_state']}\n"
            f"Compliance Status: {record['compliance_status']}\n"
            f"Risk Level:        {record['risk_level']}\n"
            f"Violations:\n - " + "\n - ".join(record["violations"]) + "\n\n"
            f"Action Required: Review and rotate this credential per the IAM Rotation Runbook."
        )

        try:
            self.sns.publish(TopicArn=self.topic_arn, Subject=subject[:100], Message=message)
            first_alerted = prev.get("FirstAlertedAt") if prev else None
            self.history.save_notification_record(
                access_key_id=key_id,
                username=record["username"],
                risk_level=record["risk_level"],
                signature=signature,
                escalated=prev.get("Escalated", False) if prev else False,
                first_alerted_at=first_alerted,
            )
            logger.info(f"SNS alert sent for {key_id} ({record['username']}).")
            return True
        except ClientError as e:
            logger.error(f"SNS publish failed for {key_id}: {e}")
            return False
