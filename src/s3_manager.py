import os
import boto3
from datetime import datetime, timezone
from botocore.exceptions import ClientError
from src.logger import get_logger

logger = get_logger("s3_manager")

class S3Manager:
    def __init__(self, config: dict):
        self.enabled = config["reporting"]["s3_upload"]
        self.bucket = config["aws"]["s3_bucket"]
        self.s3 = boto3.client("s3", region_name=config["aws"]["region"])

    def upload_file(self, local_path: str, prefix: str = "reports") -> bool:
        if not self.enabled or not os.path.exists(local_path):
            return False

        date_folder = datetime.now(timezone.utc).strftime("%Y/%m/%d")
        filename = os.path.basename(local_path)
        s3_key = f"{prefix}/{date_folder}/{filename}"

        try:
            self.s3.upload_file(
                local_path,
                self.bucket,
                s3_key,
                ExtraArgs={"ServerSideEncryption": "AES256"},
            )
            logger.info(f"Uploaded to s3://{self.bucket}/{s3_key}")
            return True
        except ClientError as e:
            logger.error(f"S3 upload failed for {local_path}: {e}")
            return False
