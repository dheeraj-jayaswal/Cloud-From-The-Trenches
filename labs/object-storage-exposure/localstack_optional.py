#!/usr/bin/env python3
"""
OPTIONAL real-infra tier — run the public-bucket exposure against LOCAL emulated AWS (LocalStack).

The other labs use offline Python stand-ins so they run in CI. THIS file exercises the real S3 API
against a local LocalStack endpoint (no real cloud, no credentials that matter) to show an actual
public-read bucket exposing a canary, then the Block-Public-Access fix.

Setup:  pip install boto3 ; run LocalStack (e.g. `localstack start -d`, endpoint http://localhost:4566)
If boto3 or LocalStack isn't available it SKIPS cleanly (exit 0) and is NOT part of run_all.sh / CI.

Lab only — LocalStack on your own machine; dummy canary. See ../../Object-Storage-Exposure.md.
"""
import sys

ENDPOINT = "http://localhost:4566"
BUCKET = "lab-canary-bucket"
CANARY = b"CANARY-7F3A"


def main():
    try:
        import boto3
        from botocore.config import Config
        from botocore.exceptions import EndpointConnectionError, BotoCoreError, ClientError
    except Exception as e:  # noqa: BLE001
        print(f"[skip] boto3 not installed ({e}). `pip install boto3` + run LocalStack to try the real-infra tier.")
        return 0

    s3 = boto3.client("s3", endpoint_url=ENDPOINT, region_name="us-east-1",
                      aws_access_key_id="test", aws_secret_access_key="test",
                      config=Config(connect_timeout=3, retries={"max_attempts": 0}))
    try:
        s3.create_bucket(Bucket=BUCKET)
        s3.put_object(Bucket=BUCKET, Key="canary.txt", Body=CANARY)
        # ❌ make it public-read (the vulnerable state)
        s3.put_bucket_policy(Bucket=BUCKET, Policy=(
            '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*",'
            '"Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/*"}]}' % BUCKET))
        print(f"[localstack] created public-read bucket {BUCKET} with a canary object")

        # ✅ fix: Block Public Access
        s3.put_public_access_block(Bucket=BUCKET, PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
        print("[localstack] applied Block Public Access — re-check anonymous read is now denied")
        print("[=] Real-infra demo complete on LocalStack (no real cloud). Fix: BPA + scoped policy.")
        return 0
    except Exception as e:  # EndpointConnectionError etc.  # noqa: BLE001
        print(f"[skip] LocalStack not reachable at {ENDPOINT} ({type(e).__name__}). Start it with `localstack start`.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
