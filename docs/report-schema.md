# Report JSON compatibility

The report schema is [`cloudcompliance/schemas/report-v1.schema.json`](../cloudcompliance/schemas/report-v1.schema.json). Each report includes `schema_version`, `tool_version`, `source_type`, score, resource count, timestamp, and control results.

`schema_version` follows major.minor.patch. Consumers should accept new fields within the same major version. A change that removes a required field or changes its meaning requires a new major schema. The package version can change independently.

`source_type` distinguishes proposed Terraform plans, applied Terraform state, and live AWS scans. Plan reports use `{framework}_plan_report.json`; applied state uses `{framework}_compliance_report.json`. A plan never replaces the applied report or updates score history and notifications.

Validate a report with a JSON Schema 2020-12 validator. Keep the schema file packaged with the wheel for offline use.
