"""Compatibility checks for Terraform's public machine-readable JSON formats."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cloudcompliance import __version__
from cloudcompliance.report import extract_resources, evaluate_controls, get_source_type, load_controls


class TerraformJSONCompatibilityTests(unittest.TestCase):
    def test_show_state_keeps_nested_and_indexed_resources(self):
        state = {
            "format_version": "1.2",
            "values": {"root_module": {
                "resources": [{"address": "aws_s3_bucket.root", "mode": "managed", "type": "aws_s3_bucket", "name": "root", "values": {"bucket": "root"}},
                              {"address": "data.aws_region.current", "mode": "data", "type": "aws_region", "name": "current", "values": {}}],
                "child_modules": [{"address": "module.app[\"east\"]", "resources": [
                    {"address": "module.app[\"east\"].aws_ebs_volume.disk[0]", "mode": "managed", "type": "aws_ebs_volume", "name": "disk", "index": 0, "values": {"encrypted": True}}
                ]}]
            }}
        }
        resources = extract_resources(state)
        self.assertEqual([r["address"] for r in resources], ["aws_s3_bucket.root", "module.app[\"east\"].aws_ebs_volume.disk[0]"])
        self.assertEqual(resources[1]["module"], 'module.app["east"]')
        self.assertEqual(get_source_type(state), "terraform_state")

    def test_plan_uses_planned_values_and_marks_unknown_evidence(self):
        plan = {
            "format_version": "1.0", "errored": False,
            "prior_state": {"values": {"root_module": {"resources": [
                {"address": "aws_kms_key.key", "type": "aws_kms_key", "name": "key", "values": {"enable_key_rotation": True}}
            ]}}},
            "planned_values": {"root_module": {"resources": [
                {"address": "aws_kms_key.key", "type": "aws_kms_key", "name": "key", "values": {}},
                {"address": "aws_security_group.web", "type": "aws_security_group", "name": "web", "values": {"ingress": []}}
            ]}},
            "resource_changes": [
                {"address": "aws_kms_key.key", "change": {"after_unknown": {"enable_key_rotation": True}}},
                {"address": "aws_security_group.web", "change": {"after_unknown": {"ingress": [{"cidr_blocks": True}]}}},
            ],
        }
        resources = extract_resources(plan)
        self.assertEqual(get_source_type(plan), "terraform_plan")
        self.assertEqual(len(resources), 2)
        violations = evaluate_controls(resources, load_controls(), provider="aws")
        self.assertNotEqual(violations["CC6.1"]["status"], "PASS")
        self.assertNotEqual(violations["CC6.7"]["status"], "PASS")
        self.assertTrue(any("evidence unavailable" in v for v in violations["CC6.7"]["violations"]))

    def test_empty_destroy_plan_does_not_fall_back_to_prior_state(self):
        plan = {"format_version": "1.0", "planned_values": {}, "prior_state": {"values": {"root_module": {"resources": [{"type": "aws_s3_bucket", "name": "old", "values": {}}]}}}}
        self.assertEqual(extract_resources(plan), [])

    def test_rejects_unsupported_or_failed_plan(self):
        for data in ({"format_version": "2.0", "values": {}}, {"format_version": "1.0", "errored": True, "planned_values": {}}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                extract_resources(data)

    def test_cli_gate_saves_evidence_before_failing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plan = root / "plan.json"
            output = root / "evidence"
            plan.write_text(json.dumps({"format_version": "1.0", "planned_values": {"root_module": {"resources": []}}}))
            env = os.environ.copy()
            env.pop("COMPLIANCE_DIR", None)
            env.pop("LAMBDA_TASK_ROOT", None)
            command = [str(Path(sys.executable).with_name("cloudcompliance")), "report", "--input", str(plan), "--output-dir", str(output), "--fail-under", "80", "--sarif"]
            result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            report = json.loads((output / "soc2_compliance_report.json").read_text())
            self.assertEqual(report["source_type"], "terraform_plan")
            self.assertEqual(report["tool_version"], __version__)
            self.assertEqual(report["compliance_score"], 0)
            self.assertTrue((output / "soc2_compliance_report.md").exists())
            self.assertTrue((output / "soc2_compliance_report.sarif").exists())

    def test_cli_version_matches_package(self):
        result = subprocess.run([str(Path(sys.executable).with_name("cloudcompliance")), "--version"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(__version__, result.stdout)

    def test_report_global_flags_are_preserved(self):
        from unittest.mock import patch
        from cloudcompliance.cli import main
        with patch.object(sys, "argv", ["cloudcompliance", "--pdf", "report"]), \
             patch("cloudcompliance.cli.load_tfstate", return_value={"resources": []}), \
             patch("cloudcompliance.cli.print_report") as report:
            main()
            self.assertTrue(report.call_args.kwargs["pdf"])


if __name__ == "__main__":
    unittest.main()
