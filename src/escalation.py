import boto3
from datetime import datetime, timezone
from botocore.exceptions import ClientError
from src.logger import get_logger

logger = get_logger("escalation")

class EscalationManager:
    def __init__(self, config: dict, history_manager):
        self.enabled = config["escalation"]["enabled"]
        self.escalation_after_days = config["escalation"]["escalation_after_days"]
        self.topic_arn = config["aws"]["sns_topic_arn"]
        self.sns = boto3.client("sns", region_name=config["aws"]["region"])
        self.history = history_manager

    def check_and_escalate(self, record: dict) -> bool:
        if not self.enabled or record.get("compliance_status") != "OVERDUE":
            return False

        key_id = record["access_key_id"]
        prev = self.history.get_notification_record(key_id)
        if not prev or prev.get("Escalated"):
            return False

        first_alerted_str = prev.get("FirstAlertedAt")
        if not first_alerted_str:
            return False

        first_alerted = datetime.fromisoformat(first_alerted_str)
        days_unresolved = (datetime.now(timezone.utc) - first_alerted).days

        if days_unresolved < self.escalation_after_days:
            return False

        subject = f"[ESCALATION] Overdue IAM Key Unresolved ({days_unresolved}d): {record['username']}"
        message = (
            f"ESCALATION NOTICE: Unresolved Overdue IAM Access Key\n"
            f"----------------------------------------\n"
            f"User:            {record['username']}\n"
            f"Access Key ID:   {key_id}\n"
            f"Owner:           {record['owner']} ({record['department']})\n"
            f"Key Age:         {record['age_days']} days\n"
            f"Days Unresolved: {days_unresolved} days since initial alert\n\n"
            f"This key has exceeded the {self.escalation_after_days}-day remediation window. "
            f"Immediate security team review is required."
        )

        try:
            self.sns.publish(TopicArn=self.topic_arn, Subject=subject[:100], Message=message)
            self.history.save_notification_record(
                access_key_id=key_id,
                username=record["username"],
                risk_level=record["risk_level"],
                signature=prev.get("AlertSignature", ""),
                escalated=True,
                first_alerted_at=first_alerted_str,
            )
            logger.warning(f"Escalation alert sent for {key_id} ({record['username']}).")
            return True
        except ClientError as e:
            logger.error(f"Escalation SNS publish failed for {key_id}: {e}")
            return False
