# Project improvement list

## Next

- [ ] Make the pull request audit workflow generate a `terraform show -json` plan from a safe test environment or accept an uploaded plan artifact. A checkout does not contain `terraform.tfstate`.
- [ ] Add policy checks for standalone security group rules and newer AWS resources. The current deep checks focus on a small set of resource types.
- [ ] Add a documented dependency update policy and review Dependabot pull requests against the Python matrix.
- [ ] Replace the unpinned Checkov action and decide whether its scan should block merges. It currently uses `@master` with `soft_fail: true`.
- [ ] Add a dedicated integration test that generates a Terraform plan in LocalStack and checks report output before merge.
- [ ] Review the AWS provider 6.x migration in a separate change, including generated plan differences and LocalStack support.

## Later

- [ ] Separate framework control mappings and cloud provider checks so each rule can be versioned and tested independently.
- [ ] Show plan and applied state results side by side in the dashboard with clear source labels.
- [ ] Add a stable JSON schema for report consumers and document compatibility guarantees.
- [ ] Measure scan time and API calls for large accounts before adding concurrency or caching.
