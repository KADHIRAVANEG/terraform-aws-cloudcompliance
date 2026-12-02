"""Regression coverage for the security and correctness bugs found in the audit."""

import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError
from fastapi.testclient import TestClient

from cloudcompliance import dashboard, report
from cloudcompliance.assistant import generate_offline_guidance
from cloudcompliance.aws_inventory import list_items
from cloudcompliance.drift.detector import DriftDetector
from cloudcompliance.opa import evaluate_rego
from cloudcompliance.pr_bot import generate_pr_comment, run_pr_check
from cloudcompliance.remediation import RemediationEngine
from cloudcompliance.scanner import LiveAWSScanner
from cloudcompliance.wizard import run_wizard


class TestSecurityRegressions(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def test_open_management_ports_are_detected(self):
        rules = [
            {
                "cidr_blocks": ["0.0.0.0/0"],
                "from_port": 0,
                "to_port": 65535,
                "protocol": "tcp",
            },
            {
                "ipv6_cidr_blocks": ["::/0"],
                "from_port": 22,
                "to_port": 22,
                "protocol": "tcp",
            },
            {
                "cidr_blocks": ["0.0.0.0/0"],
                "from_port": 0,
                "to_port": 0,
                "protocol": "-1",
            },
            {
                "cidr_blocks": ["0.0.0.0/0"],
                "from_port": 3300,
                "to_port": 5500,
                "protocol": "6",
            },
        ]
        for kind in ["aws_security_group", "aws_default_security_group"]:
            for rule in rules:
                with self.subTest(kind=kind, rule=rule):
                    resources = [
                        {
                            "type": kind,
                            "name": "unsafe",
                            "attributes": {"ingress": [rule]},
                        }
                    ]
                    self.assertTrue(
                        report.evaluate_deep_attributes(resources).get("CC6.1")
                    )

    def test_private_management_and_public_https_are_allowed(self):
        rules = [
            {"cidr_blocks": ["10.0.0.0/8"], "from_port": 22, "to_port": 22},
            {"ipv6_cidr_blocks": ["::/0"], "from_port": 443, "to_port": 443},
            {
                "cidr_blocks": ["0.0.0.0/0"],
                "from_port": 22,
                "to_port": 22,
                "protocol": "icmp",
            },
        ]
        resources = [
            {
                "type": "aws_security_group",
                "name": "safe",
                "attributes": {"ingress": rules},
            }
        ]
        self.assertFalse(report.evaluate_deep_attributes(resources))

    def test_all_instances_inspected_and_data_sources_excluded(self):
        state = {
            "resources": [
                {
                    "type": "aws_ebs_volume",
                    "name": "data",
                    "instances": [
                        {"index_key": "safe", "attributes": {"encrypted": True}},
                        {"index_key": "unsafe", "attributes": {"encrypted": False}},
                    ],
                },
                {
                    "mode": "data",
                    "type": "aws_kms_key",
                    "name": "lookup",
                    "instances": [{"attributes": {}}],
                },
                {"type": "aws_ebs_volume", "name": "removed", "instances": []},
            ]
        }
        resources = report.extract_resources(state)
        self.assertEqual(len(resources), 2)
        self.assertTrue(report.evaluate_deep_attributes(resources).get("CC6.7"))

    def test_frameworks_receive_encryption_violations(self):
        resources = [
            {
                "type": "aws_kms_key",
                "name": "key",
                "attributes": {"enable_key_rotation": False},
            },
            {
                "type": "aws_s3_bucket_server_side_encryption_configuration",
                "name": "enc",
                "attributes": {"id": "enc"},
            },
        ]
        for framework, control in [("hipaa", "164.312(a)(2)(iv)"), ("pcidss", "Req-3")]:
            with self.subTest(framework=framework):
                result = report.evaluate_controls(
                    resources, report.load_controls(framework), provider="aws"
                )
                self.assertNotEqual(result[control]["status"], "PASS")
                self.assertTrue(result[control]["violations"])

    def test_missing_attributes_cannot_prove_compliance(self):
        controls = report.load_controls()
        types = {
            t for c in controls.values() for t in c["resources"] if t.startswith("aws_")
        }
        results = report.evaluate_controls(
            [{"type": t, "name": "synthetic", "attributes": {}} for t in types],
            controls,
            provider="aws",
        )
        self.assertFalse(any(c["status"] == "PASS" for c in results.values()))

    def test_remote_uri_preserved(self):
        with (
            patch.object(
                report, "load_tfstate", return_value={"resources": []}
            ) as loader,
            patch.object(report, "print_report"),
        ):
            report.run(tfstate_path="s3://synthetic-bucket/state.json")
        loader.assert_called_once_with("s3://synthetic-bucket/state.json")

    def test_remote_state_body_closed(self):
        body = MagicMock()
        body.__enter__.return_value.read.return_value = b'{"resources": []}'
        with patch("boto3.client") as factory:
            factory.return_value.get_object.return_value = {"Body": body}
            self.assertEqual(
                report.load_tfstate("s3://synthetic-bucket/state.json"),
                {"resources": []},
            )
        body.__exit__.assert_called_once()

    @patch("boto3.Session")
    def test_live_scanner_preserves_open_ingress(self, session):
        client = session.return_value.client.return_value
        client.can_paginate.return_value = False
        client.describe_vpcs.return_value = {"Vpcs": []}
        client.describe_subnets.return_value = {"Subnets": []}
        client.describe_flow_logs.return_value = {"FlowLogs": []}
        client.describe_security_groups.return_value = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-unsafe",
                    "GroupName": "unsafe",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                }
            ]
        }
        scanner = LiveAWSScanner()
        scanner.scan_vpc(["us-east-1"])
        self.assertTrue(
            report.evaluate_deep_attributes(scanner.discovered_resources).get("CC6.1")
        )

    @patch("boto3.Session")
    def test_partial_s3_public_block_does_not_pass(self, session):
        client = session.return_value.client.return_value
        client.can_paginate.return_value = False
        client.list_buckets.return_value = {"Buckets": [{"Name": "synthetic-bucket"}]}
        client.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": {"BlockPublicAcls": True}
        }
        scanner = LiveAWSScanner()
        scanner.scan_s3()
        self.assertNotIn(
            "aws_s3_bucket_public_access_block",
            [r["type"] for r in scanner.discovered_resources],
        )

    def test_inventory_includes_later_pages(self):
        client = MagicMock()
        client.can_paginate.return_value = True
        client.get_paginator.return_value.paginate.return_value = [
            {"Roles": [{"RoleName": "first"}]},
            {"Roles": [{"RoleName": "second"}]},
        ]
        items = list_items(client, "list_roles", "Roles")
        self.assertEqual([item["RoleName"] for item in items], ["first", "second"])
        client.list_roles.assert_not_called()

    @patch("boto3.Session")
    def test_permission_failure_not_clean_drift_scan(self, session):
        client = session.return_value.client.return_value
        client.can_paginate.return_value = False
        client.list_buckets.side_effect = RuntimeError("AccessDenied synthetic")
        client.describe_vpcs.side_effect = RuntimeError("AccessDenied synthetic")
        client.get_paginator.side_effect = RuntimeError("AccessDenied synthetic")
        output = self.directory / "drift.json"
        detector = DriftDetector("synthetic", output_path=str(output))
        with (
            patch.object(detector, "load_tfstate", return_value={"resources": []}),
            patch.object(detector, "send_alert") as alert,
        ):
            with self.assertRaisesRegex(RuntimeError, "incomplete"):
                detector.run()
        alert.assert_not_called()
        saved = json.loads(output.read_text())
        self.assertEqual(saved["status"], "INCOMPLETE")
        self.assertEqual(len(saved["errors"]), 4)

    @patch("boto3.Session")
    def test_clean_drift_replaces_stale_report(self, session):
        client = session.return_value.client.return_value
        client.can_paginate.return_value = False
        client.list_buckets.return_value = {"Buckets": []}
        client.describe_vpcs.return_value = {"Vpcs": []}
        client.get_paginator.return_value.paginate.return_value = []
        output = self.directory / "drift.json"
        output.write_text('{"drift_count": 99}')
        detector = DriftDetector("synthetic", output_path=str(output))
        with (
            patch.object(detector, "load_tfstate", return_value={"resources": []}),
            patch.object(detector, "send_alert"),
        ):
            self.assertEqual(detector.run(), 0)
        self.assertEqual(json.loads(output.read_text())["drift_count"], 0)

    @patch("boto3.Session")
    def test_drift_module_instances_remain_distinct(self, session):
        detector = DriftDetector("synthetic")
        resources = detector.extract_tfstate_resources(
            {
                "resources": [
                    {
                        "module": "module.first",
                        "type": "aws_s3_bucket",
                        "name": "data",
                        "instances": [
                            {"index_key": 0, "attributes": {"bucket": "first"}},
                            {"index_key": 1, "attributes": {"bucket": "second"}},
                        ],
                    },
                    {
                        "module": "module.second",
                        "type": "aws_s3_bucket",
                        "name": "data",
                        "instances": [{"attributes": {"bucket": "third"}}],
                    },
                ]
            }
        )
        self.assertEqual(len(resources), 3)
        self.assertIn("module.first.aws_s3_bucket.data[1]", resources)

    @patch("boto3.Session")
    def test_live_scan_errors_abort_evaluation(self, session):
        scanner = LiveAWSScanner()

        def incomplete_scan():
            scanner.scan_errors = ["AccessDenied synthetic"]
            return []

        with (
            patch.object(scanner, "run_scan", side_effect=incomplete_scan),
            patch("cloudcompliance.scanner.print_report") as output,
        ):
            with self.assertRaisesRegex(RuntimeError, "incomplete"):
                scanner.evaluate()
        output.assert_not_called()

    def test_missing_regression_baseline_rejected(self):
        for path in [None, str(self.directory / "missing.json")]:
            with (
                self.subTest(path=path),
                patch("cloudcompliance.pr_bot.load_tfstate") as loader,
            ):
                self.assertEqual(
                    run_pr_check("unused.json", path, fail_on_regression=True), 1
                )
                loader.assert_not_called()
        _, compliant = generate_pr_comment({}, 100, [], fail_on_regression=True)
        self.assertFalse(compliant)

    def test_remote_baseline_is_loaded(self):
        with patch(
            "cloudcompliance.pr_bot.load_tfstate", return_value={"resources": []}
        ) as loader:
            self.assertEqual(
                run_pr_check(
                    "current.json",
                    "s3://synthetic-bucket/base.json",
                    min_score=0,
                    fail_on_regression=True,
                ),
                0,
            )
        self.assertEqual(loader.call_args.args[0], "s3://synthetic-bucket/base.json")

    def test_remediation_preserves_existing_tags(self):
        engine = RemediationEngine(compliance_dir=self.directory)
        s3 = MagicMock()
        s3.get_bucket_tagging.return_value = {
            "TagSet": [{"Key": "Owner", "Value": "Security"}]
        }
        with (
            patch.object(engine, "_client", return_value=s3),
            patch.object(engine, "open_github_pr"),
        ):
            engine.remediate_unmanaged_bucket(
                {
                    "resource_id": "synthetic-bucket",
                    "severity": "MEDIUM",
                    "drift_type": "UNMANAGED",
                }
            )
        self.assertIn(
            {"Key": "Owner", "Value": "Security"},
            s3.put_bucket_tagging.call_args.kwargs["Tagging"]["TagSet"],
        )

    def test_remediation_does_not_overwrite_unreadable_tags(self):
        engine = RemediationEngine(compliance_dir=self.directory)
        for code, should_write in [("AccessDenied", False), ("NoSuchTagSet", True)]:
            with self.subTest(code=code):
                client = MagicMock()
                client.get_bucket_tagging.side_effect = ClientError(
                    {"Error": {"Code": code}}, "GetBucketTagging"
                )
                with (
                    patch.object(engine, "_client", return_value=client),
                    patch.object(engine, "open_github_pr"),
                ):
                    engine.remediate_unmanaged_bucket(
                        {
                            "resource_id": "synthetic-bucket",
                            "severity": "MEDIUM",
                            "drift_type": "UNMANAGED",
                        }
                    )
                self.assertEqual(client.put_bucket_tagging.called, should_write)

    def test_action_inputs_are_literal_arguments(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / "action.yml").read_text()
        script = textwrap.dedent(source.rsplit("run: |\n", 1)[1])
        self.assertNotIn("${{", script)
        for payload in [
            "state; touch injected; #",
            "$(touch injected)",
            "state with spaces.json",
        ]:
            with self.subTest(payload=payload):
                args_file = self.directory / "args"
                env = {
                    "PATH": os.environ.get("PATH", ""),
                    "ARGS_FILE": str(args_file),
                    "CURRENT_STATE": payload,
                    "BASE_STATE": "base file.json",
                    "FRAMEWORK": "soc2",
                    "MIN_SCORE": "80",
                    "FAIL_ON_REGRESSION": "true",
                    "POST_COMMENT": "false",
                }
                stub = 'cloudcompliance() { printf "%s\\0" "$@" > "$ARGS_FILE"; }\n'
                subprocess.run(
                    ["bash", "-c", stub + script],
                    cwd=self.directory,
                    env=env,
                    check=True,
                )
                args = args_file.read_bytes().decode().split("\0")
                self.assertEqual(args[args.index("--current-state") + 1], payload)
                self.assertIn("base file.json", args)
                self.assertFalse((self.directory / "injected").exists())

    def test_dashboard_auth_and_traversal(self):
        with (
            patch.object(dashboard, "COMPLIANCE_DIR", self.directory),
            patch.dict(
                os.environ, {"CLOUDCOMPLIANCE_API_KEY": "synthetic-token"}, clear=True
            ),
        ):
            with TestClient(dashboard.app) as client:
                for path in ["/api/status", "/metrics", "/api/download/bundle"]:
                    self.assertEqual(client.get(path).status_code, 401)
                self.assertEqual(client.post("/api/actions/drift").status_code, 401)
                headers = {"X-API-Key": "synthetic-token"}
                self.assertEqual(
                    client.get("/api/status", headers=headers).status_code, 200
                )
                self.assertEqual(
                    client.get(
                        "/api/status?framework=../../etc/passwd", headers=headers
                    ).status_code,
                    400,
                )

    def test_bundle_excludes_symlinks(self):
        evidence = self.directory / "evidence"
        evidence.mkdir()
        private = self.directory / "private.json"
        private.write_text('{"synthetic_secret": "test-only"}')
        (evidence / "linked.json").symlink_to(private)
        (evidence / "report.json").write_text("{}")
        with (
            patch.object(dashboard, "COMPLIANCE_DIR", evidence),
            patch.dict(os.environ, {}, clear=True),
        ):
            with TestClient(dashboard.app) as client:
                response = client.get("/api/download/bundle")
        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
            self.assertNotIn("evidence/linked.json", archive.namelist())
            self.assertIn("evidence/report.json", archive.namelist())

    def test_wizard_refuses_to_overwrite_existing_configuration(self):
        existing = self.directory / "variables.tf"
        existing.write_text("original configuration")
        with self.assertRaises(FileExistsError):
            run_wizard(output_dir=self.directory, non_interactive=True)
        self.assertEqual(existing.read_text(), "original configuration")
        self.assertFalse((self.directory / "main.tf").exists())

    def test_offline_assistant_does_not_invent_success(self):
        answer = generate_offline_guidance("Are we ready for an audit?", {})
        self.assertIn("0% Compliance Score", answer)
        self.assertNotIn("46 provisioned", answer)
        self.assertNotIn("Validated Control Criteria", answer)

    def test_missing_opa_cannot_silently_skip_policy(self):
        policy = self.directory / "policy.rego"
        policy.write_text("package compliance")
        with patch("cloudcompliance.opa.subprocess.run", side_effect=FileNotFoundError):
            with self.assertRaisesRegex(RuntimeError, "OPA is required"):
                evaluate_rego("state.json", str(policy))

    def test_opa_violations_fail_cli(self):
        from cloudcompliance.cli import main

        with (
            patch("sys.argv", ["cloudcompliance", "report", "--rego", "policy.rego"]),
            patch("cloudcompliance.cli.load_tfstate", return_value={"resources": []}),
            patch("cloudcompliance.cli.print_report"),
            patch(
                "cloudcompliance.opa.evaluate_rego",
                return_value={"violations": ["unsafe"]},
            ),
        ):
            with self.assertRaises(SystemExit) as result:
                main()
        self.assertEqual(result.exception.code, 1)

    def test_undefined_opa_result_cannot_pass(self):
        policy = self.directory / "policy.rego"
        policy.write_text("package compliance")
        response = MagicMock(stdout='{"result": []}')
        with patch("cloudcompliance.opa.subprocess.run", return_value=response):
            with self.assertRaisesRegex(RuntimeError, "must define"):
                evaluate_rego("state.json", str(policy))

    @unittest.skipUnless(
        shutil.which("node"), "Node.js is needed to validate dashboard JavaScript"
    )
    def test_dashboard_javascript_syntax_and_html_escaping(self):
        script = re.search(
            r"<script>(.*?)</script>", dashboard.DASHBOARD_HTML, re.DOTALL
        ).group(1)
        subprocess.run(
            ["node", "--check"],
            input=script,
            text=True,
            capture_output=True,
            check=True,
        )
        render_code = script[
            script.index("function escapeHtml") : script.rindex("fetchStatus();")
        ]
        payload = '<img src=x onerror="alert(1)">'
        data = {
            "compliance": {
                "score": 0,
                "controls": {payload: {"title": payload, "status": "FAIL"}},
            },
            "drift": {
                "count": 1,
                "findings": [
                    {
                        "resource_id": payload,
                        "severity": payload,
                        "description": payload,
                    }
                ],
            },
            "remediation": {},
            "history": [],
        }
        harness = "const nodes={}; global.document={getElementById(id){return nodes[id] ||= {style:{},innerHTML:''};}};\n"
        harness += render_code + "\nrender(" + json.dumps(data) + ");\n"
        harness += "console.log(JSON.stringify([nodes.controlsList.innerHTML,nodes.driftList.innerHTML]));"
        result = subprocess.run(
            ["node", "-e", harness], text=True, capture_output=True, check=True
        )
        for markup in json.loads(result.stdout):
            self.assertNotIn("<img", markup)
            self.assertIn("&lt;img", markup)
