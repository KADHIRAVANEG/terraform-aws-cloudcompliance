# Dependency update policy

Dependabot opens weekly pull requests for Python packages, GitHub Actions, and the Docker base image. Updates are reviewed manually. No dependency pull request merges automatically.

For Python changes, require the five version compatibility jobs, package build, and LocalStack integration job in `SOC2 Compliance Gate`. Review runtime floor changes in `pyproject.toml` and verify the built wheel installs on the oldest supported Python. Run `pip-audit` on the resolved environment when changing direct dependencies.

For GitHub Actions, pin third-party actions to full commit hashes after verifying the release tag. For Terraform provider updates, test `terraform validate`, a JSON plan, and the LocalStack integration path before merging. Major provider upgrades receive a separate migration review.

Checkov is pinned to a reviewed commit. Its scan remains advisory because the 2026-12-18 baseline had 31 findings. Review and resolve or document those findings before making it a required merge check. The existing compliance score gate and Terraform validation remain blocking.
