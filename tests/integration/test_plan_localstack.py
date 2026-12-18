"""Generate a real Terraform plan against LocalStack and assess its JSON export."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


@unittest.skipUnless(os.getenv("RUN_LOCALSTACK_PLAN_TEST") == "1", "requires LocalStack integration environment")
class TerraformPlanIntegrationTests(unittest.TestCase):
    def test_plan_report(self):
        root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            plan = work / "planned.tfplan"
            plan_json = work / "planned.json"
            evidence = work / "evidence"
            subprocess.run(["terraform", "-chdir=terraform", "plan", "-refresh=false", "-input=false", "-lock=false", "-var-file=local.tfvars", f"-out={plan}"], cwd=root, check=True, capture_output=True, text=True)
            with plan_json.open("w") as output:
                subprocess.run(["terraform", "-chdir=terraform", "show", "-json", str(plan)], cwd=root, check=True, stdout=output, text=True)
            subprocess.run(["cloudcompliance", "report", "--input", str(plan_json), "--output-dir", str(evidence), "--fail-under", "100"], cwd=root, check=True, capture_output=True, text=True)
            report = json.loads((evidence / "soc2_plan_report.json").read_text())
            self.assertEqual(report["source_type"], "terraform_plan")
            self.assertEqual(report["schema_version"], "1.0.0")
            self.assertGreater(report["total_resources"], 0)
            self.assertEqual(report["compliance_score"], 100)


if __name__ == "__main__":
    unittest.main()
