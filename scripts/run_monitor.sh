#!/bin/bash
set -euo pipefail

PROJECT_DIR="/home/ubuntu/aws-iam-lifecycle-monitor"
LOG_DIR="$PROJECT_DIR/reports/logs"
CRON_LOG="$LOG_DIR/cron_execution.log"

mkdir -p "$LOG_DIR"
cd "$PROJECT_DIR"

echo "----------------------------------------" >> "$CRON_LOG"
echo "[$(date -u '+%Y-%m-%d %H:%M:%S UTC')] Starting scheduled IAM Monitor run" >> "$CRON_LOG"

source "$PROJECT_DIR/venv/bin/activate"
python3 -m src.compliance_engine >> "$CRON_LOG" 2>&1

echo "[$(date -u '+%Y-%m-%d %H:%M:%S UTC')] Completed scheduled IAM Monitor run" >> "$CRON_LOG"
