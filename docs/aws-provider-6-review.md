# AWS provider 6 migration review

Reviewed 2026-12-18 in an isolated copy of `terraform/`. The repository remains on `~> 5.0` pending a separate migration change.

The [official version 6 upgrade guide](https://github.com/hashicorp/terraform-provider-aws/blob/main/website/docs/guides/version-6-upgrade.html.markdown) describes broad region handling changes. An isolated `terraform init` selected AWS provider 6.75.0, and `terraform validate` passed. A no-state plan with `local.tfvars` proposed 47 creates under both provider 5.100.0 and 6.75.0, with identical resource addresses. Provider 6 added a `region` attribute to most planned resources and new computed alarm fields such as `evaluation_window` and `warm_up_configuration`.

I also applied the v6 configuration against an isolated LocalStack 3.4.0 container. Most resources were created, but CloudWatch metric alarm creation repeatedly received HTTP 500 responses from LocalStack. The container logged `Operation detection failed. Missing Action in request for query-protocol service ServiceModel(cloudwatch)` for `PutMetricAlarm`. I stopped the apply after repeated retries. This is a concrete LocalStack 3.4.0 compatibility blocker for the current test environment, so the provider constraint stays on 5.x.

These results do not prove an upgrade against existing AWS state. Before changing the version constraint, retest with a LocalStack release that understands the provider's CloudWatch request format, then test refresh and apply with disposable AWS state, inspect changes and replacements, and confirm report and drift outputs. Keep any state migration and provider lock update in that separate change.
