from datetime import datetime, timezone

class KeyAnalyzer:
    def __init__(self, config: dict):
        self.warning_days = config["rotation_policy"]["warning_days"]
        self.critical_days = config["rotation_policy"]["critical_days"]
        self.overdue_days = config["rotation_policy"]["overdue_days"]
        self.unused_after_days = config["unused_key_policy"]["unused_after_days"]

    def analyze(self, key_record: dict) -> dict:
        now = datetime.now(timezone.utc)
        age_days = (now - key_record["create_date"]).days

        last_used_date = key_record["last_used_date"]
        days_since_used = (now - last_used_date).days if last_used_date else None

        status = key_record["status"]
        if status == "Inactive":
            credential_state = "INACTIVE"
            compliance_status = "INACTIVE"
        else:
            # Determine compliance status based on age
            if age_days >= self.overdue_days:
                compliance_status = "OVERDUE"
            elif age_days >= self.critical_days:
                compliance_status = "CRITICAL"
            elif age_days >= self.warning_days:
                compliance_status = "WARNING"
            else:
                compliance_status = "COMPLIANT"

            # Determine credential state
            if last_used_date is None:
                credential_state = "NEVER_USED"
            elif days_since_used >= self.unused_after_days:
                credential_state = "UNUSED"
            elif age_days >= self.overdue_days:
                credential_state = "OVERDUE"
            elif age_days >= self.warning_days:
                credential_state = "APPROACHING_DEADLINE"
            else:
                credential_state = "ACTIVE"

        return {
            **key_record,
            "age_days": age_days,
            "days_since_used": days_since_used,
            "credential_state": credential_state,
            "compliance_status": compliance_status,
        }
