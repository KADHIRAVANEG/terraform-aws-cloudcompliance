import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from cloudcompliance import dashboard
from cloudcompliance.report import print_report


class PlanDashboardTests(unittest.TestCase):
    def test_plan_and_applied_reports_remain_distinct(self):
        results = {"CC6.1": {"title": "Access", "description": "Network", "status": "PASS", "matched": ["aws_vpc"], "missing": [], "violations": []}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch("cloudcompliance.notifications.notify_compliance_score") as notify:
                print_report(results, [], output_dir=root, source_type="terraform_state")
                notify.assert_called_once()
                notify.reset_mock()
                print_report(results, [], output_dir=root, source_type="terraform_plan")
                notify.assert_not_called()
            self.assertTrue((root / "soc2_compliance_report.json").exists())
            self.assertTrue((root / "soc2_plan_report.json").exists())
            self.assertFalse((root / "soc2_plan_report.json").read_text() == (root / "soc2_compliance_report.json").read_text())
            with patch.object(dashboard, "COMPLIANCE_DIR", root):
                response = TestClient(dashboard.app).get("/api/status?framework=soc2")
            self.assertEqual(response.status_code, 200)
            data = response.json()
            self.assertEqual(data["compliance"]["source_type"], "terraform_state")
            self.assertEqual(data["planned"]["source_type"], "terraform_plan")
            self.assertIn('id="plannedScore"', dashboard.DASHBOARD_HTML)
            self.assertIn('id="appliedScore"', dashboard.DASHBOARD_HTML)


if __name__ == "__main__":
    unittest.main()
