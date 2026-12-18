#!/usr/bin/env python3
"""
CloudCompliance — Live Agentless Cloud Security Posture Management (CSPM) Scanner
Queries AWS APIs directly via boto3 to evaluate SOC2/HIPAA/PCI-DSS compliance
without requiring terraform.tfstate. Supports single-region and multi-region scans.
"""

import os
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional

import boto3
from rich.console import Console
from cloudcompliance.aws_inventory import list_items

from cloudcompliance.report import (
    evaluate_controls,
    get_default_compliance_dir,
    load_controls,
    print_report,
)

console = Console()


class LiveAWSScanner:
    """Agentless CSPM Scanner inspecting live AWS environment across one or multiple regions."""

    def __init__(
        self,
        endpoint_url: Optional[str] = None,
        region: Optional[str] = None,
        all_regions: bool = False,
        regions: Optional[List[str]] = None,
    ):
        self.endpoint_url = endpoint_url or os.getenv("AWS_ENDPOINT_URL") or os.getenv("LOCALSTACK_ENDPOINT")
        self.region = region or os.getenv("AWS_DEFAULT_REGION", os.getenv("AWS_REGION", "us-east-1"))
        self.all_regions = all_regions
        self.specified_regions = [r.strip() for r in regions if r.strip()] if regions else []

        session_kwargs = {"region_name": self.region}
        is_local = self.endpoint_url and (
            "localhost" in self.endpoint_url
            or "127.0.0.1" in self.endpoint_url
            or "localstack" in self.endpoint_url
        )
        if is_local and not os.getenv("AWS_ACCESS_KEY_ID"):
            session_kwargs["aws_access_key_id"] = "test"
            session_kwargs["aws_secret_access_key"] = "test"

        self.session = boto3.Session(**session_kwargs)
        self.discovered_resources: List[Dict[str, Any]] = []
        self.scan_errors: List[str] = []

    def _record_error(self, exc: Exception):
        code = getattr(exc, "response", {}).get("Error", {}).get("Code")
        if code not in {"NoSuchEntity", "NoSuchEntityException", "NoSuchBucketPolicy", "NoSuchPublicAccessBlockConfiguration", "ServerSideEncryptionConfigurationNotFoundError"}:
            self.scan_errors.append(str(exc))

    def get_target_regions(self) -> List[str]:
        """Determine target regions to scan based on explicit list or account active regions."""
        if self.specified_regions:
            return self.specified_regions

        if self.all_regions:
            try:
                ec2 = self._client("ec2")
                resp = ec2.describe_regions(AllRegions=False)
                active = [r["RegionName"] for r in resp.get("Regions", []) if "RegionName" in r]
                if active:
                    return active
            except Exception as e:
                self._record_error(e)
                console.print(f"[yellow]  Warning discovering regions: {e}. Falling back to {self.region}[/yellow]")

        return [self.region]

    def _client(self, service: str, region_name: Optional[str] = None):
        kwargs = {}
        if self.endpoint_url:
            kwargs["endpoint_url"] = self.endpoint_url
        target_region = region_name or self.region
        if target_region:
            kwargs["region_name"] = target_region
        return self.session.client(service, **kwargs)

    def _add_resource(
        self,
        res_type: str,
        name: str,
        attributes: Optional[Dict[str, Any]] = None,
        tags: Optional[Dict[str, str]] = None,
        region: Optional[str] = None,
    ):
        attrs = dict(attributes) if attributes is not None else {"id": name}
        if region:
            attrs["region"] = region
        self.discovered_resources.append({
            "type": res_type,
            "name": name,
            "module": "live_aws",
            "attributes": attrs,
            "tags": tags or {},
            "live": True,
            "region": region or self.region,
        })

    def scan_s3(self):
        """Discover S3 buckets, encryption, public access block, versioning, policies (Global)."""
        console.print("[dim]  Scanning S3 storage & access boundaries...[/dim]")
        s3 = self._client("s3")
        try:
            buckets = list_items(s3, "list_buckets", "Buckets")
        except Exception as e:
            self._record_error(e)
            console.print(f"[yellow]  Warning scanning S3: {e}[/yellow]")
            return

        for b in buckets:
            bname = b.get("Name")
            self._add_resource("aws_s3_bucket", bname)

            # Check encryption
            try:
                enc = s3.get_bucket_encryption(Bucket=bname)
                rules = enc.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
                if rules:
                    self._add_resource("aws_s3_bucket_server_side_encryption_configuration", f"{bname}_encryption")
            except Exception as exc:
                self._record_error(exc)

            # Check public access block
            try:
                pab = s3.get_public_access_block(Bucket=bname)
                conf = pab.get("PublicAccessBlockConfiguration", {})
                if all(conf.get(key) is True for key in ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets")):
                    self._add_resource("aws_s3_bucket_public_access_block", f"{bname}_pab", conf)
            except Exception as exc:
                self._record_error(exc)

            # Check versioning
            try:
                ver = s3.get_bucket_versioning(Bucket=bname)
                if ver.get("Status") == "Enabled":
                    self._add_resource("aws_s3_bucket_versioning", f"{bname}_versioning")
            except Exception as exc:
                self._record_error(exc)

            # Check bucket policy
            try:
                pol = s3.get_bucket_policy(Bucket=bname)
                if pol.get("Policy"):
                    self._add_resource("aws_s3_bucket_policy", f"{bname}_policy")
            except Exception as exc:
                self._record_error(exc)

    def scan_iam(self):
        """Discover IAM password policy, roles, and policies (Global)."""
        console.print("[dim]  Scanning IAM identity & access governance...[/dim]")
        iam = self._client("iam")

        # Account password policy
        try:
            pw_pol = iam.get_account_password_policy().get("PasswordPolicy", {})
            if pw_pol:
                self._add_resource("aws_iam_account_password_policy", "account_password_policy", pw_pol)
        except Exception as exc:
            self._record_error(exc)

        # Roles & role policies
        try:
            roles = list_items(iam, "list_roles", "Roles")
            for r in roles:
                rname = r.get("RoleName")
                self._add_resource("aws_iam_role", rname)
                try:
                    pols = list_items(iam, "list_role_policies", "PolicyNames", RoleName=rname)
                    for p in pols:
                        self._add_resource("aws_iam_role_policy", f"{rname}_{p}")
                    attached = list_items(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=rname)
                    for a in attached:
                        self._add_resource("aws_iam_role_policy_attachment", f"{rname}_{a.get('PolicyName')}")
                except Exception as exc:
                    self._record_error(exc)
        except Exception as e:
            self._record_error(e)
            console.print(f"[yellow]  Warning scanning IAM roles: {e}[/yellow]")

        # Customer managed policies
        try:
            pols = list_items(iam, "list_policies", "Policies", Scope="Local")
            for p in pols:
                self._add_resource("aws_iam_policy", p.get("PolicyName"))
        except Exception as exc:
            self._record_error(exc)

    def scan_kms(self, regions: Optional[List[str]] = None):
        """Discover customer managed KMS keys and aliases across target regions."""
        target_regions = regions or self.get_target_regions()
        for reg in target_regions:
            console.print(f"[dim]  Scanning KMS cryptographic key management ({reg})...[/dim]")
            kms = self._client("kms", region_name=reg)
            try:
                keys = list_items(kms, "list_keys", "Keys")
                for k in keys:
                    kid = k.get("KeyId")
                    rotation = kms.get_key_rotation_status(KeyId=kid)
                    self._add_resource("aws_kms_key", kid, {"enable_key_rotation": rotation.get("KeyRotationEnabled")}, region=reg)
            except Exception as e:
                self._record_error(e)
                console.print(f"[yellow]  Warning scanning KMS keys in {reg}: {e}[/yellow]")

            try:
                aliases = list_items(kms, "list_aliases", "Aliases")
                for a in aliases:
                    aname = a.get("AliasName")
                    if not aname.startswith("alias/aws/"):
                        self._add_resource("aws_kms_alias", aname, region=reg)
            except Exception as exc:
                self._record_error(exc)

    def scan_vpc(self, regions: Optional[List[str]] = None):
        """Discover VPCs, subnets, security groups, and flow logs across target regions."""
        target_regions = regions or self.get_target_regions()
        for reg in target_regions:
            console.print(f"[dim]  Scanning VPC network isolation & boundary controls ({reg})...[/dim]")
            ec2 = self._client("ec2", region_name=reg)

            try:
                vpcs = list_items(ec2, "describe_vpcs", "Vpcs")
                for v in vpcs:
                    self._add_resource("aws_vpc", v.get("VpcId"), region=reg)
            except Exception as e:
                self._record_error(e)
                console.print(f"[yellow]  Warning scanning VPCs in {reg}: {e}[/yellow]")

            try:
                subnets = list_items(ec2, "describe_subnets", "Subnets")
                for s in subnets:
                    self._add_resource("aws_subnet", s.get("SubnetId"), region=reg)
            except Exception as exc:
                self._record_error(exc)

            try:
                sgs = list_items(ec2, "describe_security_groups", "SecurityGroups")
                for sg in sgs:
                    ingress = [
                        {
                            "protocol": rule.get("IpProtocol"),
                            "from_port": rule.get("FromPort"),
                            "to_port": rule.get("ToPort"),
                            "cidr_blocks": [entry.get("CidrIp") for entry in rule.get("IpRanges", [])],
                            "ipv6_cidr_blocks": [entry.get("CidrIpv6") for entry in rule.get("Ipv6Ranges", [])],
                        }
                        for rule in sg.get("IpPermissions", [])
                    ]
                    if sg.get("GroupName") == "default":
                        self._add_resource("aws_default_security_group", sg.get("GroupId"), {"ingress": ingress}, region=reg)
                    else:
                        self._add_resource("aws_security_group", sg.get("GroupId"), {"ingress": ingress}, region=reg)
            except Exception as exc:
                self._record_error(exc)

            try:
                flow_logs = list_items(ec2, "describe_flow_logs", "FlowLogs")
                for fl in flow_logs:
                    self._add_resource("aws_flow_log", fl.get("FlowLogId"), region=reg)
            except Exception as exc:
                self._record_error(exc)

    def scan_cloudwatch_and_trails(self, regions: Optional[List[str]] = None):
        """Discover CloudTrail audit trails and CloudWatch log groups/alarms across target regions."""
        target_regions = regions or self.get_target_regions()
        for reg in target_regions:
            console.print(f"[dim]  Scanning CloudTrail & CloudWatch audit pipelines ({reg})...[/dim]")
            try:
                ct = self._client("cloudtrail", region_name=reg)
                trails = list_items(ct, "describe_trails", "trailList")
                for t in trails:
                    self._add_resource("aws_cloudtrail", t.get("Name"), region=reg)
            except Exception as exc:
                self._record_error(exc)

            try:
                logs = self._client("logs", region_name=reg)
                groups = list_items(logs, "describe_log_groups", "logGroups")
                for lg in groups:
                    self._add_resource("aws_cloudwatch_log_group", lg.get("logGroupName"), region=reg)

                filters = list_items(logs, "describe_metric_filters", "metricFilters")
                for mf in filters:
                    self._add_resource("aws_cloudwatch_log_metric_filter", mf.get("filterName"), region=reg)
            except Exception as exc:
                self._record_error(exc)

            try:
                cw = self._client("cloudwatch", region_name=reg)
                alarms = list_items(cw, "describe_alarms", "MetricAlarms")
                for al in alarms:
                    self._add_resource("aws_cloudwatch_metric_alarm", al.get("AlarmName"), region=reg)
            except Exception as exc:
                self._record_error(exc)

    def scan_config_and_sns(self, regions: Optional[List[str]] = None):
        """Discover AWS Config recorders and SNS notification topics across target regions."""
        target_regions = regions or self.get_target_regions()
        for reg in target_regions:
            console.print(f"[dim]  Scanning AWS Config continuous governance & alerting ({reg})...[/dim]")
            try:
                cfg = self._client("config", region_name=reg)
                recorders = list_items(cfg, "describe_configuration_recorders", "ConfigurationRecorders")
                for r in recorders:
                    self._add_resource("aws_config_configuration_recorder", r.get("name"), region=reg)

                statuses = list_items(cfg, "describe_configuration_recorder_status", "ConfigurationRecordersStatus")
                for s in statuses:
                    if s.get("recording"):
                        self._add_resource("aws_config_configuration_recorder_status", s.get("name"), region=reg)

                channels = list_items(cfg, "describe_delivery_channels", "DeliveryChannels")
                for d in channels:
                    self._add_resource("aws_config_delivery_channel", d.get("name"), region=reg)

                rules = list_items(cfg, "describe_config_rules", "ConfigRules")
                for rule in rules:
                    self._add_resource("aws_config_config_rule", rule.get("ConfigRuleName"), region=reg)
            except Exception as exc:
                self._record_error(exc)

            try:
                sns = self._client("sns", region_name=reg)
                topics = list_items(sns, "list_topics", "Topics")
                for t in topics:
                    self._add_resource("aws_sns_topic", t.get("TopicArn", "").split(":")[-1], region=reg)
            except Exception as exc:
                self._record_error(exc)

    def run_scan(self) -> List[Dict[str, Any]]:
        """Run full agentless inventory scan of the target AWS account across configured regions."""
        self.discovered_resources = []
        self.scan_errors = []
        target_regions = self.get_target_regions()
        console.print(f"[cyan]Target scan regions: {', '.join(target_regions)}[/cyan]")
        self.scan_s3()
        self.scan_iam()
        self.scan_kms(target_regions)
        self.scan_vpc(target_regions)
        self.scan_cloudwatch_and_trails(target_regions)
        self.scan_config_and_sns(target_regions)
        return self.discovered_resources

    def evaluate(
        self,
        framework: str = "soc2",
        output_dir: Optional[Path] = None,
        pdf: bool = False,
        sarif: bool = False,
    ) -> Dict[str, Any]:
        """Perform agentless scan and evaluate controls against framework."""
        console.print(f"\n[bold cyan]CloudCompliance — Starting Agentless Live AWS Audit[/bold cyan]")
        target_regions = self.get_target_regions()
        console.print(f"[dim]Regions ({len(target_regions)}): {', '.join(target_regions)} | Endpoint: {self.endpoint_url or 'Default AWS'}[/dim]\n")

        resources = self.run_scan()
        if self.scan_errors:
            raise RuntimeError("Live scan incomplete: " + "; ".join(self.scan_errors))
        console.print(f"\n[green]Discovered {len(resources)} active cloud resources via AWS APIs[/green]")

        controls = load_controls(framework)
        results = evaluate_controls(resources, controls, provider="aws")

        out_dir = Path(output_dir) if output_dir else get_default_compliance_dir()
        out_dir.mkdir(parents=True, exist_ok=True)

        print_report(
            results,
            resources,
            output_path=out_dir / f"live_aws_{framework}_report.json",
            framework=framework,
            output_dir=out_dir,
            pdf=pdf,
            sarif=sarif,
            source_type="live_aws",
        )
        return results
