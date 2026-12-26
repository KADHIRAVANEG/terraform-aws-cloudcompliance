# AWS provider 6 migration review

Reviewed 2026-12-18 in an isolated copy of `terraform/`. The repository remains on `~> 5.0` pending a separate migration change.

The [official version 6 upgrade guide](https://github.com/hashicorp/terraform-provider-aws/blob/main/website/docs/guides/version-6-upgrade.html.markdown) describes broad region handling changes. An isolated `terraform init` selected AWS provider 6.75.0, and `terraform validate` passed. A no-state plan with `local.tfvars` proposed 47 creates under both provider 5.100.0 and 6.75.0, with identical resource addresses. Provider 6 added a `region` attribute to most planned resources and new computed alarm fields such as `evaluation_window` and `warm_up_configuration`.

I also applied the v6 configuration against an isolated LocalStack 3.4.0 container. Most resources were created, but CloudWatch metric alarm creation repeatedly received HTTP 500 responses from LocalStack. The container logged `Operation detection failed. Missing Action in request for query-protocol service ServiceModel(cloudwatch)` for `PutMetricAlarm`. I stopped the apply after repeated retries. This is a concrete LocalStack 3.4.0 compatibility blocker for the current test environment, so the provider constraint stays on 5.x.

These results do not prove an upgrade against existing AWS state. Before changing the version constraint, retest with a LocalStack release that understands the provider's CloudWatch request format, then test refresh and apply with disposable AWS state, inspect changes and replacements, and confirm report and drift outputs. Keep any state migration and provider lock update in that separate change.

## Follow-up on 2026-12-22

I prepared a fresh isolated copy with the provider constraint changed to `~> 6.0`. Terraform selected AWS provider 6.75.0, but the provider download did not complete during this review; I stopped the stalled initialization. Consequently, this attempt produced no new validation, plan, or apply result. The 2026-12-18 LocalStack 3.4.0 CloudWatch failure remains the last completed integration result, and the repository stays on provider 5.x.

LocalStack 2026.03 and later [require an auth token](https://docs.localstack.cloud/aws/customization/other-installations/docker-images/). A repeatable migration test needs a supported emulator image and token (or a tested pre-token image), plus disposable AWS state for refresh and replacement analysis. Do not infer production safety from a no-state plan alone.

The manual `AWS Provider 6 Compatibility Review` workflow now performs the isolated validate and no-state plan on a GitHub runner, then applies a minimal CloudWatch alarm against LocalStack 4.14.0. It tests the specific `PutMetricAlarm` failure seen with LocalStack 3.4.0. It does not migrate existing AWS state or change the repository's provider constraint.

## GitHub runner result on 2026-12-22

[The isolated review run](https://github.com/KADHIRAVANEG/terraform-aws-cloudcompliance/actions/runs/51071602669) initialized AWS provider 6, validated the full configuration, and produced a no-state plan. LocalStack 4.14.0 accepted a minimal CloudWatch alarm; Terraform applied it and a subsequent plan found no changes. This resolves the narrow `PutMetricAlarm` HTTP 500 failure seen with LocalStack 3.4.0.

The full module apply did **not** complete. It created 45 resources, then reached its ten-minute limit with several CloudWatch alarms still in `Still creating` state. LocalStack logged HTTP 200 responses to `PutMetricAlarm`, so this appears to be a post-create read or state convergence problem, but the run does not establish its cause. The timeout interrupted Terraform and prevented an applied-state report. Provider 6 remains deferred until those alarms converge, the full integration path passes, and a refresh/plan against disposable AWS state shows acceptable changes.

## Tagged alarm diagnosis on 2026-12-24

[A smaller tagged-alarm run](https://github.com/KADHIRAVANEG/terraform-aws-cloudcompliance/actions/runs/51534747922) reproduced the failure. The untagged provider 6 alarm applied and read back successfully. A second alarm with only a `tags` map added received HTTP 200 from `PutMetricAlarm`, but every `DescribeAlarms` read returned HTTP 500. LocalStack 4.14.0 debug logs show `KeyError: 'Tags'` in its response serializer. The project alarm tags are valid Terraform input; removing production tags would hide an emulator defect. A trial of LocalStack's legacy CloudWatch provider did not complete the untagged control alarm and was cancelled, so it is not a verified workaround.

The manual workflow now checks tagged alarm readback before attempting the full module and reports this failure within 90 seconds. Retest with a LocalStack release that fixes the serializer (newer releases require an auth token), then run the full apply and disposable AWS state checks before updating the provider constraint.
