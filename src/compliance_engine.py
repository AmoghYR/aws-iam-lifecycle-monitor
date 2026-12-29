import sys
import yaml
from datetime import datetime, timezone
from src.logger import get_logger
from src.iam_discovery import IAMDiscovery
from src.key_analyzer import KeyAnalyzer
from src.ownership_validator import OwnershipValidator
from src.exception_manager import ExceptionManager
from src.risk_engine import RiskEngine
from src.history_manager import HistoryManager
from src.rotation_tracker import RotationTracker
from src.notification import NotificationManager
from src.escalation import EscalationManager
from src.report_generator import ReportGenerator
from src.s3_manager import S3Manager

logger = get_logger("compliance_engine")

def load_config(path: str = "config/config.yaml") -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)

def run():
    logger.info("=== Starting AWS IAM Access Key Lifecycle Monitor ===")
    try:
        config = load_config()
    except Exception as e:
        logger.critical(f"Failed to load configuration: {e}")
        sys.exit(1)

    region = config["aws"]["region"]

    # Initialize modules
    discovery = IAMDiscovery(region=region)
    analyzer = KeyAnalyzer(config)
    ownership = OwnershipValidator(config)
    exceptions = ExceptionManager()
    risk_engine = RiskEngine(config)
    history = HistoryManager(config)
    rotation_tracker = RotationTracker(history)
    notifier = NotificationManager(config, history)
    escalator = EscalationManager(config, history)
    reporter = ReportGenerator(config)
    s3_manager = S3Manager(config)

    # 1. Discover IAM keys
    raw_keys = discovery.discover_all_keys()

    # 2. Analyze, validate ownership/exceptions, and score risk
    evaluated_records = []
    for key in raw_keys:
        rec = analyzer.analyze(key)
        rec = ownership.validate(rec)
        rec = exceptions.evaluate(rec)
        rec = risk_engine.evaluate(rec)
        evaluated_records.append(rec)

    # 3. Track new/retired keys in DynamoDB
    tracked_records, retired_keys = rotation_tracker.track(evaluated_records)

    # 4. Send SNS alerts (with dedup) and check escalations
    alerts_sent = 0
    escalations_sent = 0
    for rec in tracked_records:
        if notifier.notify_if_needed(rec):
            alerts_sent += 1
        if escalator.check_and_escalate(rec):
            escalations_sent += 1

    # 5. Generate CSV & JSON reports
    report_files = reporter.generate(tracked_records, retired_keys)

    # 6. Upload reports and today's log to S3
    for path in report_files:
        s3_manager.upload_file(path, prefix="reports")

    log_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    log_path = f"reports/logs/iam_monitor_{log_date}.log"
    s3_manager.upload_file(log_path, prefix="logs")

    logger.info(
        f"=== Run Complete | Keys: {len(tracked_records)} | "
        f"Retired: {len(retired_keys)} | Alerts: {alerts_sent} | Escalations: {escalations_sent} ==="
    )

if __name__ == "__main__":
    run()
