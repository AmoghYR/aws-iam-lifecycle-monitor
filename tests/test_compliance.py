import yaml
from datetime import datetime, timedelta, timezone
from src.key_analyzer import KeyAnalyzer
from src.ownership_validator import OwnershipValidator
from src.exception_manager import ExceptionManager
from src.risk_engine import RiskEngine

with open("config/config.yaml", "r", encoding="utf-8") as f:
    CFG = yaml.safe_load(f)

NOW = datetime.now(timezone.utc)
VALID_TAGS = {
    "Owner": "Amogh",
    "Environment": "Dev",
    "Application": "IAM-Monitor",
    "Department": "DevOps",
}

def evaluate_key(age_days, status="Active", days_since_used=1, tags=None):
    record = {
        "username": "test-user",
        "access_key_id": "AKIA_MOCK_KEY",
        "status": status,
        "create_date": NOW - timedelta(days=age_days),
        "last_used_date": None if days_since_used is None else NOW - timedelta(days=days_since_used),
        "last_used_service": "s3" if days_since_used is not None else "N/A",
        "last_used_region": "ap-southeast-2" if days_since_used is not None else "N/A",
        "tags": VALID_TAGS if tags is None else tags,
    }
    res = KeyAnalyzer(CFG).analyze(record)
    res = OwnershipValidator(CFG).validate(res)
    res = ExceptionManager().evaluate(res)
    return RiskEngine(CFG).evaluate(res)

def test_tc01_compliant_active_key():
    res = evaluate_key(age_days=20, days_since_used=2)
    assert res["compliance_status"] == "COMPLIANT"
    assert res["risk_level"] == "LOW"
    assert res["is_violation"] is False

def test_tc02_warning_threshold():
    res = evaluate_key(age_days=65, days_since_used=2)
    assert res["compliance_status"] == "WARNING"
    assert res["risk_level"] == "MEDIUM"

def test_tc03_critical_threshold():
    res = evaluate_key(age_days=80, days_since_used=2)
    assert res["compliance_status"] == "CRITICAL"
    assert res["risk_level"] == "HIGH"

def test_tc04_overdue_key():
    res = evaluate_key(age_days=95, days_since_used=2)
    assert res["compliance_status"] == "OVERDUE"
    assert res["risk_level"] == "CRITICAL"

def test_tc05_never_used_active_key():
    res = evaluate_key(age_days=10, days_since_used=None)
    assert res["credential_state"] == "NEVER_USED"
    assert res["risk_level"] == "HIGH"

def test_tc06_inactive_key_not_marked_overdue():
    res = evaluate_key(age_days=120, status="Inactive", days_since_used=None)
    assert res["credential_state"] == "INACTIVE"
    assert res["compliance_status"] == "INACTIVE"
    assert res["risk_level"] == "LOW"

def test_tc07_missing_ownership_tags():
    res = evaluate_key(age_days=10, tags={"Environment": "Dev"})
    assert res["ownership_compliant"] is False
    assert "Owner" in res["missing_tags"]
    assert res["risk_level"] == "MEDIUM"

def test_tc09_valid_approved_exception():
    tags = {
        **VALID_TAGS,
        "IAMRotationException": "true",
        "ExceptionReason": "Legacy billing app",
        "ExceptionOwner": "AppTeam",
        "ExceptionReviewDate": "2027-06-01",
    }
    res = evaluate_key(age_days=10, tags=tags)
    assert res["has_exception"] is True
    assert res["exception_status"] == "APPROVED"

def test_tc10_expired_exception():
    tags = {
        **VALID_TAGS,
        "IAMRotationException": "true",
        "ExceptionReason": "Legacy billing app",
        "ExceptionOwner": "AppTeam",
        "ExceptionReviewDate": "2025-01-01",
    }
    res = evaluate_key(age_days=10, tags=tags)
    assert res["exception_status"] == "EXPIRED"
    assert res["risk_level"] == "HIGH"
