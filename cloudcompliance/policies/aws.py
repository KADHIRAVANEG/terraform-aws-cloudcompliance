"""Versioned AWS resource checks used by every compliance framework."""

from dataclasses import dataclass
from typing import Callable

from cloudcompliance.report import _has_unknown_value

MANAGEMENT_PORTS = (22, 3389)
DATABASE_PORTS = (3306, 5432, 27017, 6379)


@dataclass(frozen=True)
class PolicyRule:
    control: str
    version: str
    check: Callable[[dict], list[str]]


def _unknown(resource: dict, field: str) -> bool:
    unknown = resource.get("unknown_attributes", {})
    return unknown is True or _has_unknown_value(unknown.get(field) if isinstance(unknown, dict) else unknown)


def _missing(resource: dict, field: str) -> bool:
    return resource.get("attributes", {}).get(field) is None or _unknown(resource, field)


def public_sensitive_port(attrs: dict) -> str | None:
    cidrs = attrs.get("cidr_blocks") or []
    ipv6 = attrs.get("ipv6_cidr_blocks") or []
    if attrs.get("cidr_ipv4"):
        cidrs = [*cidrs, attrs["cidr_ipv4"]]
    if attrs.get("cidr_ipv6"):
        ipv6 = [*ipv6, attrs["cidr_ipv6"]]
    if "0.0.0.0/0" not in cidrs and "::/0" not in ipv6:
        return None
    protocol = str(attrs.get("ip_protocol", attrs.get("protocol", "tcp"))).lower()
    start, end = attrs.get("from_port"), attrs.get("to_port")

    def includes(port: int) -> bool:
        return protocol == "-1" or (protocol in ("tcp", "udp", "6", "17") and isinstance(start, int) and isinstance(end, int) and start <= port <= end)

    if any(includes(port) for port in MANAGEMENT_PORTS):
        return "management"
    if any(includes(port) for port in DATABASE_PORTS):
        return "database"
    return None


def network_rule(resource: dict) -> list[str]:
    kind = resource.get("type", "")
    name = resource.get("name", "unnamed")
    attrs = resource.get("attributes") or {}
    messages = []
    if kind in ("aws_security_group", "aws_default_security_group"):
        if _missing(resource, "ingress"):
            messages.append(f"Configuration evidence unavailable for '{name}': ingress")
        for rule in attrs.get("ingress") or []:
            if not isinstance(rule, dict):
                messages.append(f"Configuration evidence unavailable for '{name}': ingress rule")
                continue
            exposure = public_sensitive_port(rule)
            if exposure:
                messages.append(f"Security group '{name}' allows unrestricted ingress on a {exposure} port from a public CIDR")
    if kind in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule") and (kind != "aws_security_group_rule" or attrs.get("type") == "ingress"):
        if kind == "aws_vpc_security_group_ingress_rule" and _missing(resource, "ip_protocol"):
            messages.append(f"Configuration evidence unavailable for '{name}': ip_protocol")
        if any(_unknown(resource, field) for field in ("cidr_ipv4", "cidr_ipv6", "cidr_blocks", "ipv6_cidr_blocks", "from_port", "to_port")):
            messages.append(f"Configuration evidence unavailable for '{name}': ingress rule")
        exposure = public_sensitive_port(attrs)
        if exposure:
            messages.append(f"Security group rule '{name}' allows unrestricted {exposure} ingress from a public CIDR")
    if kind == "aws_db_instance" and attrs.get("publicly_accessible") is True:
        messages.append(f"RDS database '{name}' is configured as publicly accessible")
    if kind == "aws_s3_bucket_public_access_block":
        flags = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
        if any(attrs.get(flag) is False for flag in flags):
            messages.append(f"S3 bucket '{name}' does not block all public access")
    return messages


def encryption_rule(resource: dict) -> list[str]:
    kind = resource.get("type", "")
    name = resource.get("name", "unnamed")
    attrs = resource.get("attributes") or {}
    field_by_type = {
        "aws_kms_key": "enable_key_rotation",
        "aws_db_instance": "storage_encrypted",
        "aws_rds_cluster": "storage_encrypted",
        "aws_ebs_volume": "encrypted",
    }
    messages = []
    if kind in field_by_type and _missing(resource, field_by_type[kind]):
        messages.append(f"Configuration evidence unavailable for '{name}': {field_by_type[kind]}")
    if kind == "aws_kms_key" and attrs.get("enable_key_rotation") is False:
        messages.append(f"KMS key '{name}' has automatic cryptographic rotation disabled")
    if kind in ("aws_db_instance", "aws_rds_cluster") and attrs.get("storage_encrypted") is False:
        messages.append(f"RDS resource '{name}' has storage encryption disabled")
    if kind == "aws_ebs_volume" and attrs.get("encrypted") is False:
        messages.append(f"EBS volume '{name}' is unencrypted at rest")
    return messages


def availability_rule(resource: dict) -> list[str]:
    kind = resource.get("type", "")
    name = resource.get("name", "unnamed")
    attrs = resource.get("attributes") or {}
    messages = []
    if kind in ("aws_db_instance", "aws_rds_cluster"):
        retention = attrs.get("backup_retention_period", 1)
        if retention is not None and int(retention) == 0:
            messages.append(f"RDS database '{name}' has automated backup retention set to 0 days (disabled)")
    if kind == "aws_s3_bucket_versioning":
        versioning = attrs.get("versioning_configuration") or []
        if isinstance(versioning, list) and versioning and isinstance(versioning[0], dict) and versioning[0].get("status") == "Suspended":
            messages.append(f"S3 bucket '{name}' has versioning suspended")
    return messages


RULES = (
    PolicyRule("CC6.1", "1.0.0", network_rule),
    PolicyRule("CC6.7", "1.0.0", encryption_rule),
    PolicyRule("A1.1", "1.0.0", availability_rule),
)
POLICY_VERSION = "1.0.0"


def evaluate_aws_resources(resources: list) -> dict:
    violations = {}
    for resource in resources:
        for rule in RULES:
            messages = rule.check(resource)
            if messages:
                violations.setdefault(rule.control, []).extend(messages)
    return violations
