from src.logger import get_logger

logger = get_logger("rotation_tracker")

class RotationTracker:
    def __init__(self, history_manager):
        self.history = history_manager

    def track(self, current_records: list[dict]) -> tuple[list[dict], list[dict]]:
        previous_inventory = self.history.get_all_inventory_records()
        current_key_ids = {r["access_key_id"] for r in current_records}

        # 1. Detect retired keys (present before, not retired yet, missing now)
        retired_keys = []
        retired_users = set()
        for key_id, prev in previous_inventory.items():
            if key_id not in current_key_ids and prev.get("Status") != "Retired":
                self.history.mark_key_retired(key_id, prev.get("Username", "unknown"))
                retired_keys.append({
                    "access_key_id": key_id,
                    "username": prev.get("Username", "unknown"),
                    "event": "RETIRED",
                })
                retired_users.add(prev.get("Username", "unknown"))

        # 2. Detect new keys and rotation completions
        updated_records = []
        for record in current_records:
            key_id = record["access_key_id"]
            username = record["username"]

            if key_id not in previous_inventory:
                if username in retired_users:
                    event = "ROTATION_COMPLETED"
                    logger.info(f"Rotation completed for {username}: new key {key_id}")
                else:
                    event = "NEW_KEY"
                    logger.info(f"New access key detected for {username}: {key_id}")
            else:
                event = "EXISTING"

            record["lifecycle_event"] = event
            self.history.save_inventory_record(record, lifecycle_event=event)
            updated_records.append(record)

        return updated_records, retired_keys
