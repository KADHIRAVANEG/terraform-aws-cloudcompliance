# Project improvement list

## Next

- [ ] Complete the AWS provider 6 migration test with a supported LocalStack image and disposable AWS state. Provider download stalled during the 2026-12-22 follow-up; see `docs/aws-provider-6-review.md`.

- [x] Make the pull request audit workflow generate base and proposed `terraform show -json` plans. See `.github/workflows/compliance-pr.yml`.
- [x] Add standalone security group, RDS cluster, S3 public access, and versioning checks. See `cloudcompliance/policies/aws.py`.
- [x] Add a dependency update policy and weekly Dependabot proposals reviewed against the Python matrix. See `docs/dependency-policy.md`.
- [x] Pin Checkov and decide its gate policy. It remains advisory while the 31 baseline findings are reviewed. See `docs/dependency-policy.md`.
- [x] Add a Terraform plan integration test in the LocalStack CI job. See `tests/integration/test_plan_localstack.py`.
- [x] Review AWS provider 6 plan changes and LocalStack behavior. The migration is deferred due to a CloudWatch API incompatibility. See `docs/aws-provider-6-review.md`.

## Later

- [x] Separate versioned AWS rules and framework mappings. See `cloudcompliance/policies/`.
- [x] Show proposed plan and applied state results side by side in the dashboard.
- [x] Add report JSON Schema v1 and compatibility guarantees. See `docs/report-schema.md`.
- [x] Measure synthetic S3 scan time and API call scaling. See `docs/performance.md`.
- [x] Build and smoke test the container in pull requests; update the publish action to Node.js 24. See `.github/workflows/docker-check.yml`.
