from datetime import datetime, timezone

class ExceptionManager:
    def evaluate(self, key_record: dict) -> dict:
        tags = key_record.get("tags", {})
        is_exception = str(tags.get("IAMRotationException", "")).lower() == "true"

        if not is_exception:
            return {
                **key_record,
                "has_exception": False,
                "exception_status": "NONE",
                "exception_reason": "",
                "exception_owner": "",
                "exception_review_date": "",
            }

        reason = tags.get("ExceptionReason", "").strip()
        owner = tags.get("ExceptionOwner", "").strip()
        review_date_str = tags.get("ExceptionReviewDate", "").strip()

        if not reason or not owner or not review_date_str:
            status = "INVALID_INCOMPLETE"
        else:
            try:
                review_date = datetime.strptime(review_date_str, "%Y-%m-%d").replace(
                    tzinfo=timezone.utc
                )
                now = datetime.now(timezone.utc)
                status = "EXPIRED" if now > review_date else "APPROVED"
            except ValueError:
                status = "INVALID_DATE_FORMAT"

        return {
            **key_record,
            "has_exception": True,
            "exception_status": status,
            "exception_reason": reason,
            "exception_owner": owner,
            "exception_review_date": review_date_str,
        }
