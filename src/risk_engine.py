RISK_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

class RiskEngine:
    def __init__(self, config: dict):
        self.never_used_risk = config["unused_key_policy"].get("never_used_risk", "HIGH")

    def _elevate(self, current: str, candidate: str) -> str:
        return candidate if RISK_RANK[candidate] > RISK_RANK[current] else current

    def evaluate(self, record: dict) -> dict:
        risk = "LOW"
        violations = []

        state = record["credential_state"]
        compliance = record["compliance_status"]

        # 1. Age-based rotation compliance (Active keys only)
        if state != "INACTIVE":
            if compliance == "OVERDUE":
                risk = self._elevate(risk, "CRITICAL")
                violations.append(f"Key is overdue for rotation ({record['age_days']} days old)")
            elif compliance == "CRITICAL":
                risk = self._elevate(risk, "HIGH")
                violations.append(f"Key reached critical rotation threshold ({record['age_days']} days old)")
            elif compliance == "WARNING":
                risk = self._elevate(risk, "MEDIUM")
                violations.append(f"Key approaching rotation deadline ({record['age_days']} days old)")

            # 2. Usage-based checks
            if state == "NEVER_USED":
                risk = self._elevate(risk, self.never_used_risk)
                violations.append("Active key has never been used")
            elif state == "UNUSED":
                risk = self._elevate(risk, "HIGH")
                violations.append(f"Active key unused for {record['days_since_used']} days")

        # 3. Ownership tag validation
        if not record["ownership_compliant"]:
            risk = self._elevate(risk, "MEDIUM")
            violations.append(f"Missing required tags: {', '.join(record['missing_tags'])}")

        # 4. Exception validation
        if record["has_exception"]:
            if record["exception_status"] == "EXPIRED":
                risk = self._elevate(risk, "HIGH")
                violations.append(f"Rotation exception expired on {record['exception_review_date']}")
            elif record["exception_status"] != "APPROVED":
                risk = self._elevate(risk, "MEDIUM")
                violations.append(f"Invalid rotation exception ({record['exception_status']})")

        # Escalate to CRITICAL if multiple HIGH findings exist
        if len(violations) >= 2 and risk == "HIGH":
            risk = "CRITICAL"

        return {
            **record,
            "risk_level": risk,
            "violations": violations,
            "is_violation": len(violations) > 0,
        }
