"""Measure S3 inventory scan scaling with a deterministic synthetic account.

Run: python scripts/benchmark_scan.py --buckets 1000 10000
"""

import argparse
import json
import time

from cloudcompliance.scanner import LiveAWSScanner


class SyntheticS3:
    def __init__(self, bucket_count: int):
        self.bucket_count = bucket_count
        self.calls = 0

    def can_paginate(self, operation: str) -> bool:
        return False

    def list_buckets(self) -> dict:
        self.calls += 1
        return {"Buckets": [{"Name": f"bucket-{index:06d}"} for index in range(self.bucket_count)]}

    def get_bucket_encryption(self, Bucket: str) -> dict:
        self.calls += 1
        return {"ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}}

    def get_public_access_block(self, Bucket: str) -> dict:
        self.calls += 1
        return {"PublicAccessBlockConfiguration": {name: True for name in ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets")}}

    def get_bucket_versioning(self, Bucket: str) -> dict:
        self.calls += 1
        return {"Status": "Enabled"}

    def get_bucket_policy(self, Bucket: str) -> dict:
        self.calls += 1
        return {"Policy": "{}"}


def measure(bucket_count: int) -> dict:
    scanner = LiveAWSScanner(region="us-east-1")
    client = SyntheticS3(bucket_count)
    scanner._client = lambda service: client
    started = time.perf_counter()
    scanner.scan_s3()
    elapsed = time.perf_counter() - started
    return {"buckets": bucket_count, "resources": len(scanner.discovered_resources), "api_calls": client.calls, "seconds": round(elapsed, 4), "scenario": "synthetic_s3_no_network"}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--buckets", type=int, nargs="+", default=[1000, 10000])
    args = parser.parse_args()
    for count in args.buckets:
        if count < 1:
            parser.error("bucket counts must be positive")
        print(json.dumps(measure(count)))


if __name__ == "__main__":
    main()
