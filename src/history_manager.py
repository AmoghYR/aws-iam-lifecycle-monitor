import boto3
from datetime import datetime, timezone
from botocore.exceptions import ClientError
from src.logger import get_logger

logger = get_logger("history_manager")

class HistoryManager:
    def __init__(self, config: dict):
        self.region = config["aws"]["region"]
        self.table_name = config["aws"]["dynamodb_table"]
        self.dynamodb = boto3.resource("dynamodb", region_name=self.region)
        self.table = self.dynamodb.Table(self.table_name)

    def get_all_inventory_records(self) -> dict:
        """Return all previous INVENTORY records keyed by AccessKeyId."""
        records = {}
        try:
            response = self.table.scan(
                FilterExpression="RecordType = :rt",
                ExpressionAttributeValues={":rt": "INVENTORY"},
            )
            for item in response.get("Items", []):
                records[item["AccessKeyId"]] = item
            while "LastEvaluatedKey" in response:
                response = self.table.scan(
                    FilterExpression="RecordType = :rt",
                    ExpressionAttributeValues={":rt": "INVENTORY"},
                    ExclusiveStartKey=response["LastEvaluatedKey"],
                )
                for item in response.get("Items", []):
                    records[item["AccessKeyId"]] = item
        except ClientError as e:
            logger.error(f"Failed to scan DynamoDB inventory: {e}")
        return records

    def save_inventory_record(self, record: dict, lifecycle_event: str = "EXISTING"):
        now_iso = datetime.now(timezone.utc).isoformat()
        try:
            self.table.put_item(
                Item={
                    "AccessKeyId": record["access_key_id"],
                    "RecordType": "INVENTORY",
                    "Username": record["username"],
                    "Status": record["status"],
                    "RiskLevel": record["risk_level"],
                    "ComplianceStatus": record["compliance_status"],
                    "LifecycleEvent": lifecycle_event,
                    "LastSeenAt": now_iso,
                }
            )
        except ClientError as e:
            logger.error(f"Failed to save inventory for {record['access_key_id']}: {e}")

    def mark_key_retired(self, access_key_id: str, username: str):
        now_iso = datetime.now(timezone.utc).isoformat()
        try:
            self.table.update_item(
                Key={"AccessKeyId": access_key_id, "RecordType": "INVENTORY"},
                UpdateExpression="SET #s = :s, LifecycleEvent = :le, RetiredAt = :ra",
                ExpressionAttributeNames={"#s": "Status"},
                ExpressionAttributeValues={
                    ":s": "Retired",
                    ":le": "RETIRED",
                    ":ra": now_iso,
                },
            )
            logger.info(f"Marked key {access_key_id} ({username}) as RETIRED in DynamoDB.")
        except ClientError as e:
            logger.error(f"Failed to mark {access_key_id} as retired: {e}")

    def get_notification_record(self, access_key_id: str) -> dict | None:
        try:
            resp = self.table.get_item(
                Key={"AccessKeyId": access_key_id, "RecordType": "NOTIFICATION"}
            )
            return resp.get("Item")
        except ClientError as e:
            logger.error(f"Failed to fetch notification record for {access_key_id}: {e}")
            return None

    def save_notification_record(
        self,
        access_key_id: str,
        username: str,
        risk_level: str,
        signature: str,
        escalated: bool = False,
        first_alerted_at: str | None = None,
    ):
        now_iso = datetime.now(timezone.utc).isoformat()
        try:
            self.table.put_item(
                Item={
                    "AccessKeyId": access_key_id,
                    "RecordType": "NOTIFICATION",
                    "Username": username,
                    "RiskLevel": risk_level,
                    "AlertSignature": signature,
                    "FirstAlertedAt": first_alerted_at or now_iso,
                    "LastAlertedAt": now_iso,
                    "Escalated": escalated,
                }
            )
        except ClientError as e:
            logger.error(f"Failed to save notification record for {access_key_id}: {e}")
