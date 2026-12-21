"""Price-catalogue estimate of the AWS cost of each live deployment in the run logs.

Used by analysis/AWS_Deployment_Cost.ipynb.

Method
------
1. Every iteration_*.json whose deploy_validation_result.target == "aws" is one live deployment
   (the loop and the baselines both write one snapshot per iteration, and a template is deployed
   at most once per iteration).
2. The resources a deployment created are read from its deployment log:
   CloudFormation "<LogicalId>: CREATE_COMPLETE - ..." events (type taken from the template),
   Terraform "<address>: Creation complete ..." lines (type taken from the address).
   Resources that only reached CREATE_IN_PROGRESS / "Creating..." are kept as an upper bound,
   because a resource that is being created can already be billed (a NAT gateway, for example).
3. Each created resource is priced with the AWS Price List (us-east-1, on-demand list price)
   for the lifetime of the deployment, duration_seconds, which runs from the create call until
   the stack is deleted (or until terraform destroy returns).
4. Only time-billed charges are priced. Request-, storage- and usage-billed charges (Lambda,
   S3, API calls, Config items, GuardDuty events, log ingestion, data transfer) are not.
   Free tiers and credits are ignored: this is a list-price estimate.
"""
from __future__ import annotations

import csv
import glob
import io
import json
import math
import os
import re
import urllib.request
from collections import Counter

import pandas as pd

HOURS_PER_MONTH = 730.0
PRICE_ROOT = "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws"
REGION = "us-east-1"

# --------------------------------------------------------------------------------------------
# 1. Price catalogue
# --------------------------------------------------------------------------------------------
# (price_key, offer, usageType regex, extra column filters, billing rule)
# billing rules:
#   hour_ceil            hourly rate, partial hours billed as full hours (min 1 h)
#   second_min60         hourly rate, billed per second with a 60 s minimum (EC2 Linux, Fargate)
#   second_min600        hourly rate, billed per second with a 10 min minimum (RDS)
#   month_hour           monthly rate prorated hourly (KMS, Secrets Manager, alarms, WAF)
#   month_second         monthly rate prorated by the second (EBS)
FIXED_SKUS = [
    ("nat_gateway",          "AmazonEC2",   r"^NatGateway-Hours$", {}, "hour_ceil"),
    ("public_ipv4",          "AmazonVPC",   r"^USE1-PublicIPv4:InUseAddress$", {}, "hour_ceil"),
    ("vpc_endpoint_if",      "AmazonVPC",   r"^USE1-VpcEndpoint-Hours$", {}, "hour_ceil"),
    ("tgw_attachment",       "AmazonVPC",   r"^USE1-TransitGateway-Hours$", {"PriceDescription": "VPC Attachment Hour"}, "hour_ceil"),
    ("vpn_connection",       "AmazonVPC",   r"^VPN-Usage-Hours:ipsec.1$", {}, "hour_ceil"),
    ("cloudwan_edge",        "AWSCloudWAN", r"^USE1-CloudWAN-CoreNetworkEdge-Hours$", {}, "hour_ceil"),
    ("cloudwan_attachment",  "AWSCloudWAN", r"^USE1-CloudWAN-Attachment-Hours$", {"PriceDescription": "CloudWANVPC"}, "hour_ceil"),
    ("arc_cluster",          "AWSR53AppRecoveryController", r"^Global-Cluster-Hours$", {}, "hour_ceil"),
    ("alb",                  "AWSELB",      r"^LoadBalancerUsage$", {"PriceDescription": "Application LoadBalancer-hour"}, "hour_ceil"),
    ("nlb",                  "AWSELB",      r"^LoadBalancerUsage$", {"PriceDescription": "Network LoadBalancer-hour"}, "hour_ceil"),
    ("gwlb",                 "AWSELB",      r"^LoadBalancerUsage$", {"PriceDescription": "Gateway LoadBalancer-hour"}, "hour_ceil"),
    ("clb",                  "AWSELB",      r"^LoadBalancerUsage$", {"PriceDescription": r"^\$0\.025 per LoadBalancer-hour"}, "hour_ceil"),
    ("eks_cluster",          "AmazonEKS",   r"^USE1-AmazonEKS-Hours:perCluster$", {}, "hour_ceil"),
    ("transfer_protocol",    "AWSTransfer", r"^USE1-ProtocolHours$", {"PriceDescription": "SFTP"}, "hour_ceil"),
    ("kinesis_shard",        "AmazonKinesis", r"^Storage-ShardHour$", {}, "hour_ceil"),
    ("kinesis_ondemand",     "AmazonKinesis", r"^OnDemand-StreamHour$", {}, "hour_ceil"),
    ("aoss_ocu",             "AmazonES",    r"^USE1-IndexingOCU$", {}, "hour_ceil"),
    ("apprunner_gb",         "AWSAppRunner", r"^USE1-AppRunner-Provisioned-GB-hours$", {}, "second_min60"),
    ("fargate_vcpu",         "AmazonECS",   r"^USE1-Fargate-vCPU-Hours:perCPU$", {}, "second_min60"),
    ("fargate_gb",           "AmazonECS",   r"^USE1-Fargate-GB-Hours$", {}, "second_min60"),
    ("rds_proxy_vcpu",       "AmazonRDS",   r"^USE1-RDS:ProxyUsage$", {"Database Engine": "^Any$"}, "hour_ceil"),
    ("aurora_sv2_acu",       "AmazonRDS",   r"^Aurora:ServerlessV2Usage$", {"Database Engine": "Aurora PostgreSQL"}, "second_min600"),
    ("ddb_rcu",              "AmazonDynamoDB", r"^ReadCapacityUnit-Hrs$", {"StartingRange": "^18600"}, "hour_ceil"),
    ("ddb_wcu",              "AmazonDynamoDB", r"^WriteCapacityUnit-Hrs$", {"StartingRange": "^18600"}, "hour_ceil"),
    ("apigw_cache_0.5gb",    "AmazonApiGateway", r"^USE1-ApiGatewayCacheUsage:0.5GB$", {}, "hour_ceil"),
    ("kms_key",              "awskms",      r"^us-east-1-KMS-Keys$", {}, "month_hour"),
    ("secret",               "AWSSecretsManager", r"^USE1-AWSSecretsManager-Secrets$", {}, "month_hour"),
    ("cw_alarm",             "AmazonCloudWatch", r"^CW:AlarmMonitorUsage$", {}, "month_hour"),
    ("cw_composite_alarm",   "AmazonCloudWatch", r"^CW:CompositeAlarmMonitorUsage$", {}, "month_hour"),
    ("waf_webacl",           "awswaf",      r"^USE1-WebACLV2$", {}, "month_hour"),
    ("waf_rule",             "awswaf",      r"^USE1-RuleV2$", {}, "month_hour"),
    ("ssm_advanced_param",   "AWSSystemsManager", r"^USE1-PS-Advanced-Param-Tier1$", {}, "hour_ceil"),
    ("ebs_gp2_gb",           "AmazonEC2",   r"^EBS:VolumeUsage\.gp2$", {}, "month_second"),
    ("ebs_gp3_gb",           "AmazonEC2",   r"^EBS:VolumeUsage\.gp3$", {}, "month_second"),
    ("lightsail_disk_gb",    "AmazonLightsail", r"^USE1-DiskUsage$", {}, "month_second"),
]

# Families priced by instance size: (key prefix, offer, filter function, billing rule)
FAMILY_OFFERS = ["AmazonEC2", "AmazonRDS", "AmazonElastiCache", "AmazonDAX", "AmazonSageMaker", "AmazonLightsail"]

OFFERS = sorted({o for _, o, *_ in FIXED_SKUS} | set(FAMILY_OFFERS))
GLOBAL_OFFERS = {"AWSR53AppRecoveryController"}


def _offer_url(offer: str) -> str:
    if offer in GLOBAL_OFFERS:
        return f"{PRICE_ROOT}/{offer}/current/index.csv"
    return f"{PRICE_ROOT}/{offer}/current/{REGION}/index.csv"


def _read_offer(offer: str, raw_dir: str | None):
    """Yield (meta, header, rows) of an offer's on-demand rows; EC2 is streamed and filtered."""
    path = os.path.join(raw_dir, f"{offer}.csv") if raw_dir else None
    if path and os.path.exists(path):
        fh = open(path, newline="", encoding="utf-8")
    else:
        resp = urllib.request.urlopen(_offer_url(offer), timeout=600)
        fh = io.TextIOWrapper(resp, encoding="utf-8", newline="")
    reader = csv.reader(fh)
    meta = {}
    for _ in range(5):
        k, v = next(reader)[:2]
        meta[k] = v
    header = next(reader)
    ix = {k: i for i, k in enumerate(header)}
    keep = []
    for row in reader:
        if row[ix["TermType"]] != "OnDemand":
            continue
        if offer == "AmazonEC2":
            fam = row[ix["Product Family"]]
            if fam == "Compute Instance":
                if not (row[ix["Operating System"]] == "Linux" and row[ix["Tenancy"]] == "Shared"
                        and row[ix["Pre Installed S/W"]] == "NA" and row[ix["CapacityStatus"]] == "Used"):
                    continue
            elif fam not in ("NAT Gateway", "Storage"):
                continue
        keep.append(row)
    fh.close()
    return meta, header, keep


def build_catalog(raw_dir: str | None = None) -> pd.DataFrame:
    """Download (or read from raw_dir) the us-east-1 offer files and return the priced SKUs."""
    out = []
    for offer in OFFERS:
        meta, header, rows = _read_offer(offer, raw_dir)
        df = pd.DataFrame(rows, columns=header)
        df["PricePerUnit"] = pd.to_numeric(df["PricePerUnit"], errors="coerce")
        pub = meta.get("Publication Date", "")
        base = dict(offer=offer, publication_date=pub)

        for key, off, usage_re, extra, billing in FIXED_SKUS:
            if off != offer:
                continue
            m = df[df["usageType"].astype(str).str.contains(usage_re, regex=True)]
            for col, pat in extra.items():
                m = m[m[col].astype(str).str.contains(pat, regex=True)]
            m = m[m.PricePerUnit > 0] if (m.PricePerUnit > 0).any() else m
            if m.empty:
                raise ValueError(f"no SKU for {key} in {offer}")
            r = m.sort_values("PricePerUnit").iloc[0]
            out.append({**base, "price_key": key, "usage_type": r["usageType"], "description": r["PriceDescription"],
                        "unit": r["Unit"], "usd": float(r["PricePerUnit"]), "billing": billing})

        if offer == "AmazonEC2":
            m = df[(df["Product Family"] == "Compute Instance") & (df["usageType"].str.contains(r"BoxUsage(?::|$)"))]
            m = m[m["License Model"].isin(["No License required", ""])]
            for it, g in m.groupby("Instance Type"):
                r = g.sort_values("PricePerUnit").iloc[0]
                out.append({**base, "price_key": f"ec2:{it}", "usage_type": r["usageType"], "description": r["PriceDescription"],
                            "unit": r["Unit"], "usd": float(r["PricePerUnit"]), "billing": "second_min60"})
        elif offer == "AmazonRDS":
            m = df[df["usageType"].str.contains(r"^(?:USE1-)?(?:InstanceUsage|Multi-AZUsage):db\.", regex=True)]
            m = m[m["License Model"].isin(["No license required", "No License required", ""])]
            for (eng, dep, it), g in m.groupby(["Database Engine", "Deployment Option", "Instance Type"]):
                if dep not in ("Single-AZ", "Multi-AZ"):
                    continue
                r = g.sort_values("PricePerUnit").iloc[0]
                out.append({**base, "price_key": f"rds:{eng.lower()}:{dep.lower()}:{it}", "usage_type": r["usageType"],
                            "description": r["PriceDescription"], "unit": r["Unit"], "usd": float(r["PricePerUnit"]),
                            "billing": "second_min600"})
        elif offer == "AmazonElastiCache":
            m = df[df["usageType"].str.match(r"^NodeUsage:cache\.")]
            for (eng, it), g in m.groupby(["Cache Engine", "Instance Type"]):
                r = g.sort_values("PricePerUnit").iloc[0]
                out.append({**base, "price_key": f"cache:{eng.lower()}:{it}", "usage_type": r["usageType"],
                            "description": r["PriceDescription"], "unit": r["Unit"], "usd": float(r["PricePerUnit"]),
                            "billing": "hour_ceil"})
        elif offer == "AmazonDAX":
            m = df[df["usageType"].str.match(r"^USE1-NodeUsage:dax\.")]
            for ut, g in m.groupby("usageType"):
                r = g.iloc[0]
                out.append({**base, "price_key": f"dax:{ut.split(':', 1)[1]}", "usage_type": ut,
                            "description": r["PriceDescription"], "unit": r["Unit"], "usd": float(r["PricePerUnit"]),
                            "billing": "hour_ceil"})
        elif offer == "AmazonSageMaker":
            m = df[df["usageType"].str.match(r"^USE1-Notebk:ml\.")]
            for ut, g in m.groupby("usageType"):
                r = g.iloc[0]
                out.append({**base, "price_key": f"sm_notebook:{ut.split(':', 1)[1]}", "usage_type": ut,
                            "description": r["PriceDescription"], "unit": r["Unit"], "usd": float(r["PricePerUnit"]),
                            "billing": "second_min60"})
        elif offer == "AmazonLightsail":
            m = df[df["usageType"].str.match(r"^USE1-BundleUsage:[0-9.]+GB$") & (df["Unit"] == "Hrs")]
            for ut, g in m.groupby("usageType"):
                r = g.sort_values("PricePerUnit").iloc[0]
                out.append({**base, "price_key": f"lightsail:{ut.split(':', 1)[1]}", "usage_type": ut,
                            "description": r["PriceDescription"], "unit": r["Unit"], "usd": float(r["PricePerUnit"]),
                            "billing": "hour_ceil"})
    cat = pd.DataFrame(out).drop_duplicates("price_key").sort_values("price_key").reset_index(drop=True)
    return cat


# --------------------------------------------------------------------------------------------
# 2. Templates
# --------------------------------------------------------------------------------------------
def _cfn_loader():
    import yaml

    class L(yaml.SafeLoader):
        pass

    def _tag(loader, suffix, node):
        if isinstance(node, yaml.ScalarNode):
            return {"__tag__": suffix, "v": loader.construct_scalar(node)}
        if isinstance(node, yaml.SequenceNode):
            return {"__tag__": suffix, "v": loader.construct_sequence(node, deep=True)}
        return {"__tag__": suffix, "v": loader.construct_mapping(node, deep=True)}

    L.add_multi_constructor("!", _tag)
    return L


_LOADER = None


def _unquote(x):
    if isinstance(x, dict):
        return {_unquote(k): _unquote(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_unquote(v) for v in x]
    if isinstance(x, str) and len(x) >= 2 and x[0] == x[-1] == '"':
        return x[1:-1]
    return x


class Template:
    """Resource properties and parameter defaults of one template (CloudFormation or Terraform)."""

    def __init__(self, text: str, lang: str):
        self.lang = lang
        self.resources: dict[str, dict] = {}      # id/address -> {"type": ..., "props": {...}}
        self.defaults: dict[str, object] = {}
        self.ok = False
        try:
            self._parse_cfn(text) if lang == "CFN" else self._parse_tf(text)
            self.ok = True
        except Exception:
            pass

    def _parse_cfn(self, text):
        global _LOADER
        import yaml
        if _LOADER is None:
            _LOADER = _cfn_loader()
        doc = yaml.load(text, Loader=_LOADER)
        for k, v in (doc.get("Parameters") or {}).items():
            if isinstance(v, dict) and "Default" in v:
                self.defaults[str(k)] = v["Default"]
        for k, v in (doc.get("Resources") or {}).items():
            if isinstance(v, dict) and isinstance(v.get("Type"), str):
                self.resources[str(k)] = {"type": v["Type"], "props": v.get("Properties") or {}}

    def _parse_tf(self, text):
        import hcl2
        doc = _unquote(hcl2.loads(text))     # python-hcl2 8.x keeps the quotes of string literals
        for block in doc.get("variable", []) or []:
            for name, body in block.items():
                if isinstance(body, dict) and "default" in body:
                    self.defaults[name.strip('"')] = body["default"]
        for block in doc.get("resource", []) or []:
            for rtype, named in block.items():
                for name, body in (named or {}).items():
                    self.resources[f"{rtype.strip(chr(34))}.{name.strip(chr(34))}"] = {
                        "type": rtype.strip('"'), "props": body if isinstance(body, dict) else {}}

    # value resolution: Ref/parameter defaults and ${var.x}
    def val(self, x, default=None):
        if isinstance(x, list) and len(x) == 1 and isinstance(x[0], (dict, list)) and self.lang == "TF":
            x = x[0]
        if isinstance(x, dict):
            if x.get("__tag__") == "Ref" or "Ref" in x:
                name = x.get("v") if x.get("__tag__") == "Ref" else x.get("Ref")
                return self.defaults.get(str(name), default)
            if "__tag__" in x or any(str(k).startswith("Fn::") for k in x):
                return default
            return x
        if isinstance(x, str):
            m = re.fullmatch(r"\$\{var\.([A-Za-z0-9_-]+)\}", x.strip())
            if m:
                return self.defaults.get(m.group(1), default)
            if "${" in x:
                return default
        return default if x is None else x

    def prop(self, props: dict, *names, default=None):
        for n in names:
            if n in props:
                return self.val(props[n], default)
        return default

    def first_of_type(self, *types):
        for rid, r in self.resources.items():
            if r["type"] in types:
                return r["props"]
        return None


def _num(x, default):
    try:
        return float(x)
    except (TypeError, ValueError):
        return default


def _block(x):
    """Terraform nested blocks come back from hcl2 as a list of dicts."""
    if isinstance(x, list):
        return x[0] if x and isinstance(x[0], dict) else {}
    return x if isinstance(x, dict) else {}


# --------------------------------------------------------------------------------------------
# 3. Pricing rules: resource type -> [(price_key, quantity, note)]
# --------------------------------------------------------------------------------------------
DEFAULT_EC2 = "m1.small"   # CloudFormation's default InstanceType for AWS::EC2::Instance
DEFAULT_ASG_EC2 = "t3.micro"
DEFAULT_IMAGEBUILDER_EC2 = "m5.large"
DEFAULT_EB_EC2 = "t3.micro"

# Types whose charge is usage-based (not priced here), listed so the notebook can report them.
USAGE_BASED = {
    "AWS::Config::ConfigurationRecorder", "aws_config_configuration_recorder", "AWS::Config::ConformancePack",
    "AWS::Config::ConfigRule", "aws_config_config_rule", "AWS::GuardDuty::Detector", "aws_guardduty_detector",
    "AWS::SecurityHub::Hub", "AWS::SecurityHub::Standard", "aws_securityhub_account", "AWS::Macie2::Session",
    "AWS::Detective::Graph", "AWS::CloudTrail::Trail", "aws_cloudtrail", "AWS::Glue::Job", "AWS::Glue::Crawler",
    "aws_glue_job", "AWS::Glue::Trigger", "AWS::KinesisFirehose::DeliveryStream", "AWS::DevOpsGuru::ResourceCollection",
    "AWS::Backup::BackupPlan", "aws_backup_plan", "AWS::DLM::LifecyclePolicy", "AWS::EC2::IPAM", "aws_vpc_ipam",
    "AWS::Route53::HealthCheck", "aws_grafana_workspace", "aws_prometheus_workspace", "aws_dsql_cluster",
    "AWS::CodeBuild::Project", "aws_codebuild_project", "AWS::CloudWatch::MetricStream", "AWS::EC2::FlowLog", "aws_flow_log",
    "AWS::Batch::ComputeEnvironment", "aws_batch_compute_environment", "AWS::EMRServerless::Application",
    "AWS::MediaConnect::Flow", "AWS::IVS::Channel", "AWS::Location::Tracker", "AWS::Location::GeofenceCollection",
    "AWS::Timestream::Table", "AWS::DataZone::Domain", "AWS::Bedrock::Agent", "AWS::BedrockAgentCore::Gateway",
    "AWS::SSM::Association", "aws_synthetics_canary", "AWS::Scheduler::Schedule", "AWS::Events::Rule",
}


def price_resource(rtype: str, props: dict, t: Template) -> list[tuple[str, float, str]]:
    p = lambda *n, default=None: t.prop(props, *n, default=default)
    out: list[tuple[str, float, str]] = []

    # --- networking ---------------------------------------------------------------------
    if rtype in ("AWS::EC2::NatGateway", "aws_nat_gateway"):
        out.append(("nat_gateway", 1, ""))    # private NAT gateways are billed at the same hourly rate
    elif rtype in ("AWS::EC2::EIP", "aws_eip"):
        out.append(("public_ipv4", 1, ""))
    elif rtype in ("AWS::EC2::VPCEndpoint", "aws_vpc_endpoint"):
        kind = str(p("VpcEndpointType", "vpc_endpoint_type", default="Gateway")).lower()
        if kind in ("interface", "gatewayloadbalancer"):
            subnets = p("SubnetIds", "subnet_ids", default=None)
            n = len(subnets) if isinstance(subnets, list) and subnets else 1
            out.append(("vpc_endpoint_if", n, f"{n} AZ"))
    elif rtype in ("AWS::EC2::TransitGatewayAttachment", "AWS::EC2::TransitGatewayVpcAttachment",
                   "aws_ec2_transit_gateway_vpc_attachment"):
        out.append(("tgw_attachment", 1, ""))
    elif rtype in ("AWS::EC2::VPNConnection", "aws_vpn_connection"):
        out.append(("vpn_connection", 1, ""))
        if p("TransitGatewayId", "transit_gateway_id") is not None or "TransitGatewayId" in props or "transit_gateway_id" in props:
            out.append(("tgw_attachment", 1, "VPN attachment"))
    elif rtype in ("AWS::NetworkManager::CoreNetwork", "aws_networkmanager_core_network"):
        n = 1
        pol = props.get("PolicyDocument")
        if isinstance(pol, dict):
            edges = (pol.get("core-network-configuration") or {}).get("edge-locations")
            if isinstance(edges, list) and edges:
                n = len(edges)
        out.append(("cloudwan_edge", n, f"{n} edge"))
    elif rtype in ("AWS::NetworkManager::VpcAttachment", "aws_networkmanager_vpc_attachment"):
        out.append(("cloudwan_attachment", 1, ""))
    elif rtype in ("AWS::Route53RecoveryControl::Cluster", "aws_route53recoverycontrolconfig_cluster"):
        out.append(("arc_cluster", 1, ""))
    elif rtype in ("AWS::ElasticLoadBalancingV2::LoadBalancer", "aws_lb", "aws_alb"):
        kind = str(p("Type", "load_balancer_type", default="application")).lower()
        out.append(({"network": "nlb", "gateway": "gwlb"}.get(kind, "alb"), 1, kind))
    elif rtype in ("AWS::ElasticLoadBalancing::LoadBalancer", "aws_elb"):
        out.append(("clb", 1, ""))

    # --- compute ------------------------------------------------------------------------
    elif rtype in ("AWS::EC2::Instance", "aws_instance"):
        it = p("InstanceType", "instance_type", default=None)
        if it is None and rtype == "AWS::EC2::Instance" and "LaunchTemplate" not in props:
            it = DEFAULT_EC2
        out.append((f"ec2:{it or DEFAULT_ASG_EC2}", 1, str(it or "default")))
        no_subnet = not any(k in props for k in ("SubnetId", "subnet_id", "NetworkInterfaces", "network_interface"))
        if no_subnet or str(p("associate_public_ip_address", default="")).lower() == "true":
            out.append(("public_ipv4", 1, "default-VPC public IP"))
    elif rtype in ("AWS::AutoScaling::AutoScalingGroup", "aws_autoscaling_group"):
        n = _num(p("DesiredCapacity", "desired_capacity", default=None), None)
        if n is None:
            n = _num(p("MinSize", "min_size", default=1), 1)
        lt = t.first_of_type("AWS::EC2::LaunchTemplate", "aws_launch_template", "AWS::AutoScaling::LaunchConfiguration",
                             "aws_launch_configuration") or {}
        data = lt.get("LaunchTemplateData", lt) if isinstance(lt, dict) else {}
        it = t.prop(data, "InstanceType", "instance_type", default=None) or DEFAULT_ASG_EC2
        if n > 0:
            out.append((f"ec2:{it}", n, f"{int(n)} x {it}"))
    elif rtype == "AWS::ImageBuilder::Image":
        ic = t.first_of_type("AWS::ImageBuilder::InfrastructureConfiguration") or {}
        its = t.prop(ic, "InstanceTypes", default=None)
        it = its[0] if isinstance(its, list) and its and isinstance(its[0], str) else DEFAULT_IMAGEBUILDER_EC2
        out.append((f"ec2:{it}", 1, f"build instance {it}"))
    elif rtype == "AWS::ElasticBeanstalk::Environment":
        it, single = DEFAULT_EB_EC2, False
        for s in props.get("OptionSettings") or []:
            if isinstance(s, dict):
                if s.get("OptionName") == "InstanceType":
                    it = t.val(s.get("Value"), it) or it
                if s.get("OptionName") == "EnvironmentType" and str(t.val(s.get("Value"), "")) == "SingleInstance":
                    single = True
        out.append((f"ec2:{it}", 1, f"EB {it}"))
        out.append(("public_ipv4", 1, "EB"))
        if not single:
            out.append(("alb", 1, "EB load balancer"))
    elif rtype in ("AWS::ECS::Service", "aws_ecs_service"):
        n = _num(p("DesiredCount", "desired_count", default=1 if rtype.startswith("AWS::") else 0), 1)
        launch = str(p("LaunchType", "launch_type", default="FARGATE")).upper()
        td = t.first_of_type("AWS::ECS::TaskDefinition", "aws_ecs_task_definition") or {}
        cpu = _num(t.prop(td, "Cpu", "cpu", default=256), 256) / 1024
        mem = _num(t.prop(td, "Memory", "memory", default=512), 512) / 1024
        if n > 0 and launch == "FARGATE":
            out.append(("fargate_vcpu", n * cpu, f"{int(n)} task x {cpu} vCPU"))
            out.append(("fargate_gb", n * mem, f"{int(n)} task x {mem} GB"))
    elif rtype in ("AWS::AppRunner::Service", "aws_apprunner_service"):
        ic = _block(props.get("InstanceConfiguration") or props.get("instance_configuration"))
        mem = str(t.prop(ic, "Memory", "memory", default="2 GB"))
        gb = _num(re.sub(r"[^0-9.]", "", mem) or 2, 2)
        gb = gb / 1024 if gb > 64 else gb
        out.append(("apprunner_gb", gb, f"{gb} GB provisioned"))
    elif rtype in ("AWS::EKS::Cluster", "aws_eks_cluster"):
        out.append(("eks_cluster", 1, ""))
    elif rtype in ("AWS::Lightsail::Instance", "aws_lightsail_instance"):
        b = str(p("BundleId", "bundle_id", default="nano_3_0"))
        size = {"nano": "0.5GB", "micro": "1GB", "small": "2GB", "medium": "4GB", "large": "8GB", "xlarge": "16GB",
                "2xlarge": "32GB"}.get(b.split("_")[0], "0.5GB")
        out.append((f"lightsail:{size}", 1, b))
    elif rtype in ("AWS::Lightsail::Disk", "aws_lightsail_disk"):
        out.append(("lightsail_disk_gb", _num(p("SizeInGb", "size_in_gb", default=8), 8), ""))
    elif rtype in ("AWS::SageMaker::NotebookInstance", "aws_sagemaker_notebook_instance"):
        out.append((f"sm_notebook:{p('InstanceType', 'instance_type', default='ml.t3.medium')}", 1, ""))
    elif rtype in ("AWS::Transfer::Server", "aws_transfer_server"):
        prot = p("Protocols", "protocols", default=["SFTP"])
        n = len(prot) if isinstance(prot, list) and prot else 1
        out.append(("transfer_protocol", n, f"{n} protocol"))

    # --- databases and streams ----------------------------------------------------------
    elif rtype in ("AWS::RDS::DBInstance", "aws_db_instance", "aws_rds_cluster_instance"):
        cls = str(p("DBInstanceClass", "instance_class", default="db.t3.micro"))
        eng = str(p("Engine", "engine", default="mysql")).lower()
        if cls == "db.serverless":
            out.append(("aurora_sv2_acu", 0.5, "0.5 ACU minimum"))
        else:
            name = {"mysql": "mysql", "postgres": "postgresql", "mariadb": "mariadb", "aurora-mysql": "aurora mysql",
                    "aurora": "aurora mysql", "aurora-postgresql": "aurora postgresql"}.get(eng, "mysql")
            multi = str(p("MultiAZ", "multi_az", default="false")).lower() == "true" and not name.startswith("aurora")
            out.append((f"rds:{name}:{'multi-az' if multi else 'single-az'}:{cls}", 1, f"{eng} {cls}"))
    elif rtype in ("AWS::RDS::DBProxy", "aws_db_proxy"):
        out.append(("rds_proxy_vcpu", 2, "2 vCPU minimum"))
    elif rtype in ("AWS::ElastiCache::ReplicationGroup", "aws_elasticache_replication_group",
                   "AWS::ElastiCache::CacheCluster", "aws_elasticache_cluster"):
        nt = str(p("CacheNodeType", "node_type", default="cache.t3.micro"))
        eng = str(p("Engine", "engine", default="redis")).lower()
        if rtype.endswith("CacheCluster") or rtype == "aws_elasticache_cluster":
            n = _num(p("NumCacheNodes", "num_cache_nodes", default=1), 1)
        else:
            n = _num(p("NumCacheClusters", "num_cache_clusters", default=None), None)
            if n is None:
                groups = _num(p("NumNodeGroups", "num_node_groups", default=1), 1)
                n = groups * (1 + _num(p("ReplicasPerNodeGroup", "replicas_per_node_group", default=0), 0))
        out.append((f"cache:{eng}:{nt}", n, f"{int(n)} x {nt}"))
    elif rtype in ("AWS::DAX::Cluster", "aws_dax_cluster"):
        nt = str(p("NodeType", "node_type", default="dax.t3.small"))
        n = _num(p("ReplicationFactor", "replication_factor", default=1), 1)
        out.append((f"dax:{nt}", n, f"{int(n)} x {nt}"))
    elif rtype in ("AWS::OpenSearchServerless::Collection", "aws_opensearchserverless_collection"):
        standby = str(p("StandbyReplicas", "standby_replicas", default="ENABLED")).upper() != "DISABLED"
        out.append(("aoss_ocu", 2 if standby else 1, "OCU minimum"))
    elif rtype in ("AWS::Kinesis::Stream", "aws_kinesis_stream"):
        mode = _block(props.get("StreamModeDetails") or props.get("stream_mode_details"))
        m = str(t.prop(mode, "StreamMode", "stream_mode", default="PROVISIONED")).upper()
        if m == "ON_DEMAND":
            out.append(("kinesis_ondemand", 1, "on-demand"))
        else:
            out.append(("kinesis_shard", _num(p("ShardCount", "shard_count", default=1), 1), "shards"))
    elif rtype in ("AWS::DynamoDB::Table", "aws_dynamodb_table"):
        mode = str(p("BillingMode", "billing_mode", default="PROVISIONED")).upper()
        if mode == "PROVISIONED":
            rcu = wcu = 0.0
            pt = props.get("ProvisionedThroughput")
            if isinstance(pt, dict):
                rcu += _num(t.val(pt.get("ReadCapacityUnits")), 5)
                wcu += _num(t.val(pt.get("WriteCapacityUnits")), 5)
            elif rtype == "aws_dynamodb_table":
                rcu += _num(p("read_capacity", default=0), 0)
                wcu += _num(p("write_capacity", default=0), 0)
            for g in props.get("GlobalSecondaryIndexes") or props.get("global_secondary_index") or []:
                if isinstance(g, dict):
                    gp = g.get("ProvisionedThroughput") or {}
                    rcu += _num(t.val(gp.get("ReadCapacityUnits", g.get("read_capacity"))), 0)
                    wcu += _num(t.val(gp.get("WriteCapacityUnits", g.get("write_capacity"))), 0)
            if rcu:
                out.append(("ddb_rcu", rcu, f"{rcu:g} RCU"))
            if wcu:
                out.append(("ddb_wcu", wcu, f"{wcu:g} WCU"))
    elif rtype in ("AWS::ApiGateway::Stage", "aws_api_gateway_stage"):
        if str(p("CacheClusterEnabled", "cache_cluster_enabled", default="false")).lower() == "true":
            out.append(("apigw_cache_0.5gb", 1, "cache"))

    # --- monthly, prorated ---------------------------------------------------------------
    elif rtype in ("AWS::KMS::Key", "AWS::KMS::ReplicaKey", "aws_kms_key", "aws_kms_replica_key",
                   "aws_kms_external_key", "aws_kms_replica_external_key"):
        out.append(("kms_key", 1, ""))
    elif rtype in ("AWS::SecretsManager::Secret", "aws_secretsmanager_secret"):
        out.append(("secret", 1, ""))
    elif rtype in ("AWS::CloudWatch::Alarm", "aws_cloudwatch_metric_alarm"):
        metrics = p("Metrics", "metric_query", default=None)
        n = max(1, len([m for m in metrics if isinstance(m, dict)])) if isinstance(metrics, list) else 1
        out.append(("cw_alarm", n, ""))
    elif rtype in ("AWS::CloudWatch::CompositeAlarm", "aws_cloudwatch_composite_alarm"):
        out.append(("cw_composite_alarm", 1, ""))
    elif rtype in ("AWS::WAFv2::WebACL", "aws_wafv2_web_acl"):
        rules = props.get("Rules") or props.get("rule") or []
        out.append(("waf_webacl", 1, ""))
        if isinstance(rules, list) and rules:
            out.append(("waf_rule", len(rules), f"{len(rules)} rules"))
    elif rtype in ("AWS::SSM::Parameter", "aws_ssm_parameter"):
        if str(p("Tier", "tier", default="Standard")).lower() == "advanced":
            out.append(("ssm_advanced_param", 1, ""))
    elif rtype in ("AWS::EC2::Volume", "aws_ebs_volume"):
        vt = str(p("VolumeType", "type", default="gp2")).lower()
        out.append(("ebs_gp3_gb" if vt == "gp3" else "ebs_gp2_gb", _num(p("Size", "size", default=8), 8), vt))
    return out


def billed_usd(rate: float, billing: str, qty: float, seconds: float) -> float:
    s = max(float(seconds or 0.0), 1.0)
    h_ceil = max(1, math.ceil(s / 3600))
    if billing == "hour_ceil":
        return qty * rate * h_ceil
    if billing == "second_min60":
        return qty * rate * max(s, 60) / 3600
    if billing == "second_min600":
        return qty * rate * max(s, 600) / 3600
    if billing == "month_hour":
        return qty * rate / HOURS_PER_MONTH * h_ceil
    if billing == "month_second":
        return qty * rate / HOURS_PER_MONTH * s / 3600
    raise ValueError(billing)


# --------------------------------------------------------------------------------------------
# 4. Run logs
# --------------------------------------------------------------------------------------------
_CFN_EVENT = re.compile(r"^([A-Za-z0-9]+): (CREATE_COMPLETE|CREATE_IN_PROGRESS)\b")
_TF_EVENT = re.compile(r"^(\S+): (Creation complete|Creating\.\.\.)")
_TF_TYPE = re.compile(r"(?:^|\.)((?:aws)_[a-z0-9_]+)\.[^.]+$")
LEAK_MARKERS = ("timed out", "manual cleanup may be required", "DELETE_FAILED", "ROLLBACK_FAILED", "Stalled in CREATE_IN_PROGRESS")


def _tf_addr_base(addr: str) -> str:
    return re.sub(r"\[[^\]]*\]", "", addr)


def created_resources(dv: dict, lang: str) -> tuple[list[str], list[str]]:
    """(completed, started) resource ids of one deployment, from its log."""
    done, started = [], []
    logs = dv.get("deployment_logs") or []
    if lang == "CFN":
        for line in logs:
            m = _CFN_EVENT.match(str(line))
            if not m:              # the stack's own events (iac-god-eval-xxxx) never match: hyphens
                continue
            if m.group(2) == "CREATE_COMPLETE":
                done.append(m.group(1))
            elif m.group(2) == "CREATE_IN_PROGRESS":   # a bare CREATE_FAILED was never started
                started.append(m.group(1))
        done = list(dict.fromkeys(done))
        started = list(dict.fromkeys(done + started))
    else:
        for line in logs:
            m = _TF_EVENT.match(str(line).strip())
            if m:
                (done if m.group(2) == "Creation complete" else started).append(m.group(1))
        done = list(dict.fromkeys(done))
        started = list(dict.fromkeys(done + started))
    return done, started


def lang_of_template(text: str) -> str:
    return "TF" if re.search(r'^\s*(resource|provider|terraform)\s+"?[A-Za-z_]', text or "", re.M) else "CFN"


def deployment_rows(run_dir: str, catalog: dict) -> tuple[list[dict], list[dict]]:
    """Deployment rows and resource-line rows for every live AWS deployment in one run folder."""
    deps, lines = [], []
    seen = set()
    for f in sorted(glob.glob(os.path.join(run_dir, "iteration_*.json"))):
        try:
            it = json.load(open(f))
        except Exception:
            continue
        dv = it.get("deploy_validation_result") or {}
        if str(dv.get("target", "")).lower() != "aws":
            continue
        dur = float(dv.get("duration_seconds") or 0.0)
        logs = dv.get("deployment_logs") or []
        sig = (round(dur, 2), len(logs), str(logs[-1]) if logs else "")
        if sig in seen:          # defensive: the same deployment snapshotted twice
            continue
        seen.add(sig)
        tmpl = it.get("iac_template") or ""
        lang = lang_of_template(tmpl)
        t = Template(tmpl, lang)
        done, started = created_resources(dv, lang)
        text = "\n".join(map(str, logs))
        row = {"run_dir": run_dir, "run_id": os.path.basename(run_dir), "iteration": it.get("iteration"),
               "lang": lang, "deploy_passed": bool(dv.get("passed")), "duration_s": dur,
               "n_complete": len(done), "n_started": len(started), "template_parsed": t.ok,
               "leak_risk": any(k in text for k in LEAK_MARKERS),
               "usd_complete": 0.0, "usd_started": 0.0, "unpriced_usage_types": "", "unknown_price_keys": ""}
        usage, unknown = Counter(), Counter()
        done_set = set(done)
        for rid in started:
            if lang == "CFN":
                r = t.resources.get(rid)
                rtype, props = (r["type"], r["props"]) if r else ("?", {})
            else:
                base = _tf_addr_base(rid)
                mt = _TF_TYPE.search(base)
                rtype = mt.group(1) if mt else "?"
                key = re.sub(r"^(module\.[^.]+\.)+", "", base)
                props = (t.resources.get(key) or {}).get("props", {})
            if rtype in USAGE_BASED:
                usage[rtype] += 1
            for pk, qty, note in price_resource(rtype, props, t):
                c = catalog.get(pk)
                if c is None:
                    unknown[pk] += 1
                    continue
                usd = billed_usd(c["usd"], c["billing"], qty, dur)
                complete = rid in done_set
                lines.append({"run_id": row["run_id"], "iteration": row["iteration"], "resource": rid, "type": rtype,
                              "price_key": pk, "qty": qty, "note": note, "rate_usd": c["usd"], "billing": c["billing"],
                              "duration_s": dur, "usd": usd, "complete": complete})
                row["usd_started"] += usd
                if complete:
                    row["usd_complete"] += usd
        row["unpriced_usage_types"] = ";".join(sorted(usage))
        row["unknown_price_keys"] = ";".join(f"{k}x{v}" for k, v in sorted(unknown.items()))
        deps.append(row)
    return deps, lines


def index_run_dirs(runs_dir: str) -> list[str]:
    """Every folder under runs_dir (any depth up to 3) that holds iteration_*.json files."""
    dirs = set()
    for depth in ("*", "*/*", "*/*/*"):
        for p in glob.glob(os.path.join(runs_dir, depth, "iteration_*.json")):
            dirs.add(os.path.dirname(p))
    return sorted(dirs)


_WORKER_CATALOG: dict = {}


def init_worker(catalog: dict) -> None:
    global _WORKER_CATALOG
    _WORKER_CATALOG = catalog


def safe_deployment_rows(run_dir: str) -> tuple[list[dict], list[dict]]:
    try:
        return deployment_rows(run_dir, _WORKER_CATALOG)
    except Exception as e:
        return [{"run_dir": run_dir, "run_id": os.path.basename(run_dir), "error": repr(e)}], []
