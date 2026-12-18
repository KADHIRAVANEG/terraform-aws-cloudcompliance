import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft202012Validator

from cloudcompliance.report import print_report


class ReportSchemaTests(unittest.TestCase):
    def test_generated_report_matches_public_schema(self):
        schema = json.loads((Path(__file__).parents[1] / "cloudcompliance/schemas/report-v1.schema.json").read_text())
        with tempfile.TemporaryDirectory() as directory, patch("cloudcompliance.notifications.notify_compliance_score"):
            print_report({"CC6.1": {"title": "Access", "description": "Network controls", "status": "PASS", "matched": ["aws_vpc"], "missing": [], "violations": []}}, [], output_dir=Path(directory))
            report = json.loads((Path(directory) / "soc2_compliance_report.json").read_text())
            Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(report)


if __name__ == "__main__":
    unittest.main()
