import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from src.logger import get_logger

logger = get_logger("iam_discovery")

class IAMDiscovery:
    def __init__(self, region: str = "ap-south-1"):
        retry_config = Config(retries={"max_attempts": 5, "mode": "standard"})
        self.iam = boto3.client("iam", region_name=region, config=retry_config)

    def get_user_tags(self, username: str) -> dict:
        tags = {}
        try:
            paginator = self.iam.get_paginator("list_user_tags")
            for page in paginator.paginate(UserName=username):
                for tag in page.get("Tags", []):
                    tags[tag["Key"]] = tag["Value"]
        except ClientError as e:
            logger.error(f"Failed to fetch tags for user {username}: {e}")
        return tags

    def get_key_last_used(self, access_key_id: str) -> dict:
        try:
            resp = self.iam.get_access_key_last_used(AccessKeyId=access_key_id)
            last_used = resp.get("AccessKeyLastUsed", {})
            return {
                "last_used_date": last_used.get("LastUsedDate"),  # None if never used
                "last_used_service": last_used.get("ServiceName", "N/A"),
                "last_used_region": last_used.get("Region", "N/A"),
            }
        except ClientError as e:
            logger.error(f"Failed to get last-used info for {access_key_id}: {e}")
            return {
                "last_used_date": None,
                "last_used_service": "ERROR",
                "last_used_region": "ERROR",
            }

    def discover_all_keys(self) -> list[dict]:
        """Discover all IAM users, their tags, and their access keys."""
        inventory = []
        try:
            user_paginator = self.iam.get_paginator("list_users")
            for page in user_paginator.paginate():
                for user in page.get("Users", []):
                    username = user["UserName"]
                    tags = self.get_user_tags(username)

                    key_paginator = self.iam.get_paginator("list_access_keys")
                    for key_page in key_paginator.paginate(UserName=username):
                        for key in key_page.get("AccessKeyMetadata", []):
                            key_id = key["AccessKeyId"]
                            last_used = self.get_key_last_used(key_id)

                            inventory.append({
                                "username": username,
                                "user_arn": user["Arn"],
                                "access_key_id": key_id,
                                "status": key["Status"],  # Active or Inactive
                                "create_date": key["CreateDate"],
                                "last_used_date": last_used["last_used_date"],
                                "last_used_service": last_used["last_used_service"],
                                "last_used_region": last_used["last_used_region"],
                                "tags": tags,
                            })
        except ClientError as e:
            logger.critical(f"IAM discovery failed: {e}")
            raise

        logger.info(f"Discovered {len(inventory)} access key(s) across IAM users.")
        return inventory
