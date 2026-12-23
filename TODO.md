# Project improvement list

## Next

- [ ] Complete the AWS provider 6 migration test. LocalStack 4.14.0 accepts `PutMetricAlarm`, but the full apply timed out while alarms remained in `Still creating` state. Investigate alarm read/state convergence, then test refresh against disposable AWS state. See `docs/aws-provider-6-review.md`.

- [x] Make the pull request audit workflow generate base and proposed `terraform show -json` plans. See `.github/workflows/compliance-pr.yml`.
- [x] Add standalone security group, RDS cluster, S3 public access, and versioning checks. See `cloudcompliance/policies/aws.py`.
- [x] Add a dependency update policy and weekly Dependabot proposals reviewed against the Python matrix. See `docs/dependency-policy.md`.
- [x] Pin Checkov, fix four findings, record 27 existing findings, and fail CI on new findings. See `docs/checkov-baseline.md`.
- [x] Add a Terraform plan integration test in the LocalStack CI job. See `tests/integration/test_plan_localstack.py`.
- [x] Review AWS provider 6 plan changes and LocalStack behavior. The migration remains deferred pending full apply and state testing. See `docs/aws-provider-6-review.md`.

## Later

- [x] Separate versioned AWS rules and framework mappings. See `cloudcompliance/policies/`.
- [x] Show proposed plan and applied state results side by side in the dashboard.
- [x] Add report JSON Schema v1 and compatibility guarantees. See `docs/report-schema.md`.
- [x] Measure synthetic S3 scan time and API call scaling. See `docs/performance.md`.
- [x] Build and smoke test the container in pull requests; update the publish action to Node.js 24. See `.github/workflows/docker-check.yml`.
