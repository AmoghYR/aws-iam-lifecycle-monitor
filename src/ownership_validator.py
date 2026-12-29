class OwnershipValidator:
    def __init__(self, config: dict):
        self.required_tags = config["ownership"]["required_tags"]

    def validate(self, key_record: dict) -> dict:
        tags = key_record.get("tags", {})
        missing_tags = [
            tag for tag in self.required_tags
            if not tags.get(tag) or not str(tags.get(tag)).strip()
        ]

        return {
            **key_record,
            "owner": tags.get("Owner", "UNASSIGNED"),
            "environment": tags.get("Environment", "UNASSIGNED"),
            "application": tags.get("Application", "UNASSIGNED"),
            "department": tags.get("Department", "UNASSIGNED"),
            "missing_tags": missing_tags,
            "ownership_compliant": len(missing_tags) == 0,
        }
