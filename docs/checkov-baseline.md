# Checkov baseline review

Reviewed 2026-12-22 with Checkov 3.4.3 against `terraform/`. The scan originally reported 31 findings. This change fixes four: the root S3 bucket now blocks public access and has versioning, the encrypted data bucket has versioning, and the VPC flow log retention is 365 days. The remaining 27 findings are recorded in `terraform/.checkov.baseline` by resource and check ID. The baseline is a temporary risk inventory, not a claim that these controls pass.

CI runs Checkov with the baseline and `soft_fail: false`. A finding on a new resource or check fails the job. Regenerate the baseline only after reviewing the scan and the corresponding infrastructure change; do not add a new finding to make CI pass.

| Check | Count | Review and next action |
| --- | ---: | --- |
| `CKV2_AWS_61` S3 lifecycle | 4 | Evidence and availability buckets need explicit retention rules. Define lifecycle periods that preserve required audit evidence before adding expiration. |
| `CKV2_AWS_62` S3 notifications | 4 | No event consumer is provisioned for these buckets. Design the alert or scan destination before enabling notifications. |
| `CKV_AWS_144` S3 cross-region replication | 4 | This starter module has no secondary region, replication role, or destination bucket. Add an optional disaster-recovery configuration with a cost review. |
| `CKV_AWS_18` S3 access logging | 4 | Add a dedicated log destination and avoid logging loops; check bucket policy and retention. |
| `CKV_AWS_145` S3 KMS encryption | 3 | Root test, availability, and audit buckets do not use a customer-managed key by default. Pass a key ARN into these modules and verify the key policy. |
| `CKV_AWS_158` CloudWatch KMS encryption | 2 | VPC flow and security event log groups need a key policy allowing CloudWatch Logs. Test encryption and log delivery before rollout. |
| `CKV_AWS_290` unconstrained IAM writes | 2 | Split flow-log and application policy statements by action and scope them to resource ARNs or conditions. |
| `CKV_AWS_355` IAM wildcard resources | 3 | Scope resource-aware actions. Document unavoidable account-wide list actions at statement level. |
| `CKV2_AWS_64` explicit KMS policy | 1 | Add and test a key policy with administration and service-use grants before changing the encryption module. |

The first four rows are deferred architectural controls, not security exceptions approved for production. The remaining rows are implementation work. Terraform validation and LocalStack integration continue to run alongside this scan; they do not prove AWS production behavior.

To inspect the current inventory locally:

```bash
docker run --rm -v "$PWD/terraform":/tf:ro bridgecrew/checkov:latest \
  --directory /tf --framework terraform --skip-download \
  --baseline /tf/.checkov.baseline
```
