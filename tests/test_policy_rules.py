import unittest

from cloudcompliance.policies.aws import POLICY_VERSION, RULES, evaluate_aws_resources
from cloudcompliance.policies.frameworks import MAPPING_VERSION, map_violations


class PolicyRuleTests(unittest.TestCase):
    def test_standalone_ingress_rules_detect_public_sensitive_ports(self):
        resources = [
            {"type": "aws_vpc_security_group_ingress_rule", "name": "ssh", "attributes": {"cidr_ipv4": "0.0.0.0/0", "ip_protocol": "tcp", "from_port": 22, "to_port": 22}},
            {"type": "aws_security_group_rule", "name": "db", "attributes": {"type": "ingress", "cidr_blocks": ["0.0.0.0/0"], "protocol": "tcp", "from_port": 5432, "to_port": 5432}},
            {"type": "aws_security_group_rule", "name": "outbound", "attributes": {"type": "egress", "cidr_blocks": ["0.0.0.0/0"], "protocol": "tcp", "from_port": 22, "to_port": 22}},
        ]
        messages = evaluate_aws_resources(resources)["CC6.1"]
        self.assertEqual(len(messages), 2)
        self.assertTrue(any("ssh" in message for message in messages))
        self.assertTrue(any("db" in message for message in messages))

    def test_newer_storage_and_rds_rules(self):
        resources = [
            {"type": "aws_s3_bucket_public_access_block", "name": "bucket", "attributes": {"block_public_policy": False}},
            {"type": "aws_s3_bucket_versioning", "name": "bucket", "attributes": {"versioning_configuration": [{"status": "Suspended"}]}},
            {"type": "aws_rds_cluster", "name": "cluster", "attributes": {"storage_encrypted": False, "backup_retention_period": 0}},
        ]
        violations = evaluate_aws_resources(resources)
        self.assertTrue(violations["CC6.1"])
        self.assertTrue(violations["CC6.7"])
        self.assertEqual(len(violations["A1.1"]), 2)

    def test_unknown_standalone_ingress_cannot_pass(self):
        resources = [{"type": "aws_vpc_security_group_ingress_rule", "name": "pending", "attributes": {"ip_protocol": "tcp", "from_port": 22, "to_port": 22}, "unknown_attributes": {"cidr_ipv4": True}}]
        self.assertIn("evidence unavailable", evaluate_aws_resources(resources)["CC6.1"][0])

    def test_framework_mappings_are_versioned(self):
        self.assertEqual(POLICY_VERSION, "1.0.0")
        self.assertEqual({rule.control for rule in RULES}, {"CC6.1", "CC6.7", "A1.1"})
        self.assertTrue(all(rule.version == "1.0.0" for rule in RULES))
        self.assertEqual(MAPPING_VERSION, "1.0.0")
        self.assertEqual(map_violations({"CC6.1": ["open"]}, "hipaa"), {"164.312(a)(1)": ["open"]})


if __name__ == "__main__":
    unittest.main()
