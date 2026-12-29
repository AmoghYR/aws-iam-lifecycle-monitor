import csv
import json
import os
from datetime import datetime, timezone
from src.logger import get_logger

logger = get_logger("report_generator")

CSV_FIELDS = [
    "username",
    "access_key_id",
    "status",
    "age_days",
    "last_used_date",
    "last_used_service",
    "last_used_region",
    "days_since_used",
    "owner",
    "environment",
    "application",
    "department",
    "ownership_compliant",
    "has_exception",
    "exception_status",
    "exception_review_date",
    "credential_state",
    "compliance_status",
    "risk_level",
    "lifecycle_event",
    "violations",
]

class ReportGenerator:
    def __init__(self, config: dict):
        self.formats = config["reporting"]["formats"]
        self.output_dir = "reports/daily"
        os.makedirs(self.output_dir, exist_ok=True)

    def _serialize(self, record: dict) -> dict:
        last_used = record.get("last_used_date")
        create_date = record.get("create_date")
        return {
            **record,
            "create_date": create_date.isoformat() if isinstance(create_date, datetime) else str(create_date or ""),
            "last_used_date": last_used.isoformat() if isinstance(last_used, datetime) else "NEVER",
            "violations": "; ".join(record.get("violations", [])),
        }

    def generate(self, records: list[dict], retired_keys: list[dict]) -> list[str]:
        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        generated_files = []
        serialized = [self._serialize(r) for r in records]

        if "csv" in self.formats:
            csv_path = os.path.join(self.output_dir, f"iam_compliance_report_{date_str}.csv")
            with open(csv_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=CSV_FIELDS, extrasaction="ignore")
                writer.writeheader()
                writer.writerows(serialized)
            logger.info(f"CSV report generated: {csv_path}")
            generated_files.append(csv_path)

        if "json" in self.formats:
            json_path = os.path.join(self.output_dir, f"iam_compliance_report_{date_str}.json")
            payload = {
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "total_keys_evaluated": len(serialized),
                "total_violations": sum(1 for r in records if r.get("is_violation")),
                "retired_keys_detected": retired_keys,
                "findings": serialized,
            }
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            logger.info(f"JSON report generated: {json_path}")
            generated_files.append(json_path)

        return generated_files
