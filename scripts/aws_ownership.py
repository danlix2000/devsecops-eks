"""Local receipts and read-only AWS checks for the operator scripts."""
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

STATE = Path(__file__).resolve().parents[1] / ".state"
ACCOUNT = os.environ["AWS_ACCOUNT_ID"]
REGION = os.environ["AWS_REGION"]
PROJECT = os.environ["PROJECT_NAME"]
USE = os.environ["ACCOUNT_USE"]
BINDING = dict(account=ACCOUNT, region=REGION, project=PROJECT, repository=os.environ["GITHUB_REPOSITORY"], use=USE)
CLUSTER = f"arn:aws:eks:{REGION}:{ACCOUNT}:cluster/{PROJECT}"
ROLE = f"{PROJECT}-github-publisher"
KYVERNO_ROLE = f"{PROJECT}-kyverno"
POLICY = f"arn:aws:iam::{ACCOUNT}:policy/{PROJECT}-kyverno-read"
ALIAS = f"alias/{PROJECT}-sign"
RULE = f"{PROJECT}-inspector"
TOPIC = f"arn:aws:sns:{REGION}:{ACCOUNT}:{PROJECT}-findings"
PROVIDER = f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"
REPOSITORY = f"{PROJECT}/app"
# Cleanup keeps this resource unless the operator selects it.
OPTIONAL = {"oidc-provider": "DELETE_OIDC_PROVIDER"}
# These resources belong to one cluster. The releases, the signing key and the publishing role outlive it.
CLUSTER_ONLY = ("cluster", "kyverno-iam")
# Other projects in a shared account can depend on this resource.
ACCOUNT_LEVEL = ("oidc-provider",)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(name):
    return json.loads((STATE / name).read_text())


def record(name, value):
    with (STATE / name).open("x") as out:
        json.dump(value, out, sort_keys=True)
        out.write("\n")


def digest_of(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def identity(initialize=False):
    require(BINDING["repository"], "Missing GitHub repository")
    require(not STATE.is_symlink() and not any(p.is_symlink() for p in STATE.iterdir()), "Unsafe state path")
    if initialize and not (STATE / "identity.json").exists():
        require(not any(STATE.iterdir()), "Refusing to adopt unbound state. Reconcile it manually.")
        record("identity.json", {**BINDING, "owner": uuid.uuid4().hex})
    require((STATE / "identity.json").is_file(), f"{STATE.name} contains no receipts of a setup")
    saved = read("identity.json")
    owner = saved["owner"]
    require(saved == {**BINDING, "owner": owner} and re.fullmatch("[a-f0-9]{32}", owner),
            "State belongs to a different account, region, project, repository or account use")
    return owner


def aws(*args, missing=None):
    """Return the response, or None if AWS reports the given error code."""
    result = subprocess.run(["aws", *args, "--output", "json"], text=True, capture_output=True)
    if missing and result.returncode and re.search(r"An error occurred \(" + re.escape(missing) + r"\)", result.stderr):
        return None
    # An access denial, transport failure or malformed response cannot establish absence.
    require(not result.returncode, f"AWS lookup failed for {args[0]} {args[1]}: {result.stderr.strip()}")
    data = json.loads(result.stdout)
    require(isinstance(data, dict), "Unexpected AWS response")
    return data


def require_absent(*args, missing):
    require(aws(*args, missing=missing) is None, f"{args[-1]} exists in AWS")


def require_none(field, *args):
    require(not aws(*args)[field], "AWS still lists at least one")


def other_repositories():
    """Return the repositories of other projects that depend on the registry-wide scan settings."""
    return sorted({repo["repositoryName"] for repo in aws("ecr", "describe-repositories")["repositories"]} - {REPOSITORY})


def preflight(group):
    if group == "cluster":
        require_absent("eks", "describe-cluster", "--name", PROJECT, missing="ResourceNotFoundException")
        stacks = aws("cloudformation", "list-stacks")["StackSummaries"]
        require(not any(s["StackName"].startswith(f"eksctl-{PROJECT}-") and s["StackStatus"] != "DELETE_COMPLETE"
                        for s in stacks), "Existing eksctl stack needs review")
    elif group == "publish":
        require_absent("ecr", "describe-repositories", "--repository-names", REPOSITORY, missing="RepositoryNotFoundException")
        require_absent("iam", "get-role", "--role-name", ROLE, missing="NoSuchEntity")
        require(not any(a["AliasName"] == ALIAS for a in aws("kms", "list-aliases")["Aliases"]),
                f"{ALIAS} exists in AWS")
    elif group == "alerts":
        require_absent("events", "describe-rule", "--name", RULE, missing="ResourceNotFoundException")
        require_absent("sns", "get-topic-attributes", "--topic-arn", TOPIC, missing="NotFound")
    elif group == "kyverno":
        require_absent("iam", "get-policy", "--policy-arn", POLICY, missing="NoSuchEntity")
        require_absent("iam", "get-role", "--role-name", KYVERNO_ROLE, missing="NoSuchEntity")
    elif group == "scanning":
        others = other_repositories()
        require(not others, f"Other repositories use the registry scan settings: {', '.join(others)}")
    else:
        raise ValueError("Unknown creation group")


def creation(resource):
    """Return the creation time as a moment, because the AWS CLI prints it in the time zone of the operator."""
    return datetime.fromisoformat(resource["createdAt"])


def check_tags(tags, owner):
    if isinstance(tags, list):
        tags = {t.get("Key", t.get("TagKey")): t.get("Value", t.get("TagValue")) for t in tags}
    require(tags.get("Project") == PROJECT and tags.get("ProjectOwner") == owner,
            "Live project or owner tag mismatch")


def cluster(owner, save=False):
    live = aws("eks", "describe-cluster", "--name", PROJECT)["cluster"]
    require(live["arn"] == CLUSTER and live["name"] == PROJECT and live["createdAt"] and live["endpoint"],
            "Cluster identity mismatch")
    check_tags(live["tags"], owner)
    receipt = {**{key: live[key] for key in ("arn", "createdAt", "endpoint")},
               "vpc": live["resourcesVpcConfig"]["vpcId"], "issuer": live["identity"]["oidc"]["issuer"]}
    if save:
        require(live["status"] == "ACTIVE" and (STATE / "cluster.started").is_file(),
                "Cluster creation not confirmed")
        record("cluster.json", receipt)
    else:
        saved = read("cluster.json")
        require({**saved, "createdAt": creation(saved)} == {**receipt, "createdAt": creation(receipt)},
                "Cluster no longer matches the creation receipt")
    return live


def check(kind, owner):
    require(USE == "dedicated" or kind not in ACCOUNT_LEVEL, f"Cleanup cannot change {kind} in a shared account")
    if kind == "cluster":
        cluster(owner)
        return CLUSTER
    if kind == "app-repo":
        arn = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{REPOSITORY}"
        saved = read("app-repo.json")["repository"]
        live, = aws("ecr", "describe-repositories", "--repository-names", REPOSITORY)["repositories"]
        require(saved["repositoryArn"] == live["repositoryArn"] == arn and
                creation(saved) == creation(live) and saved["repositoryName"] == REPOSITORY,
                f"ECR receipt mismatch for {REPOSITORY}")
        check_tags(aws("ecr", "list-tags-for-resource", "--resource-arn", arn)["tags"], owner)
        return arn
    if kind in ("role", "kyverno-iam"):
        if kind == "role":
            arn = f"arn:aws:iam::{ACCOUNT}:role/{ROLE}"
            saved = read("github-role.json")["Role"]
            live = aws("iam", "get-role", "--role-name", ROLE)["Role"]
            field = "RoleId"
        else:
            arn = POLICY
            saved = read("kyverno-iam.json")["Policy"]
            live = aws("iam", "get-policy", "--policy-arn", arn)["Policy"]
            field = "PolicyId"
        require(saved["Arn"] == live["Arn"] == arn and saved[field] and saved[field] == live[field],
                f"IAM receipt mismatch for {kind}")
        tags = (aws("iam", "list-role-tags", "--role-name", ROLE) if kind == "role" else
                aws("iam", "list-policy-tags", "--policy-arn", arn))
        check_tags(tags["Tags"], owner)
        return arn
    if kind == "rule":
        arn = f"arn:aws:events:{REGION}:{ACCOUNT}:rule/{RULE}"
        require((STATE / "rule-arn").read_text().strip() == arn, "Rule ARN mismatch")
        check_tags(aws("events", "list-tags-for-resource", "--resource-arn", arn)["Tags"], owner)
        return arn
    if kind == "topic":
        require((STATE / "topic-arn").read_text().strip() == TOPIC, "Topic ARN mismatch")
        check_tags(aws("sns", "list-tags-for-resource", "--resource-arn", TOPIC)["Tags"], owner)
        return TOPIC
    if kind in ("key", "key-alias"):
        saved = read("key.json")["KeyMetadata"]
        key = saved["KeyId"]
        arn = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{key}"
        require(saved["Arn"] == arn and re.fullmatch("[a-f0-9-]{36}", key), "Key ARN mismatch")
        check_tags(aws("kms", "list-resource-tags", "--key-id", arn)["Tags"], owner)
        if (STATE / "key-alias-created").exists() and not (STATE / "key-alias.deleted").exists():
            aliases = aws("kms", "list-aliases", "--key-id", arn)["Aliases"]
            require(any(a["AliasName"] == ALIAS and a["TargetKeyId"] == key for a in aliases),
                    "Key alias target changed")
        return ALIAS if kind == "key-alias" else arn
    if kind == "oidc-provider":
        require(read("provider-created.json")["OpenIDConnectProviderArn"] == PROVIDER, "OIDC provider ARN mismatch")
        live = aws("iam", "get-open-id-connect-provider", "--open-id-connect-provider-arn", PROVIDER)
        check_tags(live["Tags"], owner)
        # An account has one provider for GitHub, so other projects can depend on it.
        others = [role["RoleName"] for role in aws("iam", "list-roles")["Roles"]
                  if role["RoleName"] != ROLE and PROVIDER in json.dumps(role["AssumeRolePolicyDocument"])]
        require(not others, f"Other roles trust the GitHub OIDC provider: {', '.join(others)}")
        return PROVIDER
    if kind == "scanning":
        require(USE == "dedicated" or not other_repositories(), "Other repositories use the registry scan settings")
        previous = read("previous-scanning.json")
        expected = read("scanning-set.json")["registryScanningConfiguration"]
        current = aws("ecr", "get-registry-scanning-configuration")["scanningConfiguration"]
        require(expected == current and expected["scanType"] == "ENHANCED" and
                expected["rules"] == read("scan-rules.json") and previous["scanType"] in ("BASIC", "ENHANCED")
                and isinstance(previous.get("rules", []), list), "Registry scanning configuration drift")
        return f"{ACCOUNT}/{REGION}/restore-{previous['scanType']}"
    raise ValueError("Unknown receipt type")


# Process all checks before allowing the first change. Check each target again at execution.
RESOURCES = {
    "cluster": ("cluster.json", "cluster.deleted"),
    "kyverno-iam": ("kyverno-iam.json", "kyverno-iam.deleted"),
    "rule": ("rule-arn", "rule.deleted"),
    "topic": ("topic-arn", "topic.deleted"),
    "scanning": ("scanning-set.json", "scanning.restored"),
    "role": ("github-role.json", "role.deleted"),
    "oidc-provider": ("provider-created.json", "oidc-provider.deleted"),
    "app-repo": ("app-repo.json", "app-repo.deleted"),
    "key-alias": ("key-alias-created", "key-alias.deleted"),
    "key": ("key.json", "key.deletion-scheduled"),
}


# These files select a target or hold a setting that cleanup restores.
APPROVED = sorted({receipt for receipt, _ in RESOURCES.values()} |
                  {"identity.json", "previous-inspector.json", "previous-scanning.json", "scan-rules.json"})


def plan(owner, scope):
    require(scope in ("cluster", "full"), "Select the cleanup scope cluster or full")
    if (STATE / "cluster.started").exists() and not (STATE / "cluster.json").is_file():
        raise ValueError("Unconfirmed cluster creation. Inspect EKS and CloudFormation manually.")
    targets = []
    for kind, (receipt, done) in RESOURCES.items():
        if (STATE / done).exists() or not (STATE / receipt).exists():
            continue
        if kind in OPTIONAL and os.environ.get(OPTIONAL[kind]) != "yes":
            continue
        if scope == "cluster" and kind not in CLUSTER_ONLY:
            continue
        if kind == "scanning" and USE == "shared" and other_repositories():
            print("WARNING: Other repositories use the registry scan settings, so cleanup keeps them.", file=sys.stderr)
            continue
        targets.append((kind, check(kind, owner)))
    for name in unconfirmed():
        print(f"WARNING: AWS did not confirm {name}. Search the account for tag ProjectOwner={owner}.", file=sys.stderr)
    # The approval covers the scope, the targets and the receipts, but no working file of another script.
    digest = hashlib.sha256(json.dumps([BINDING, owner, scope, targets], sort_keys=True).encode())
    for name in APPROVED:
        if (STATE / name).exists():
            digest.update(name.encode() + b"\0" + (STATE / name).read_bytes() + b"\0")
    print("CONFIRM_PLAN", digest.hexdigest())
    for kind, target in targets:
        print(kind, target)


def unconfirmed():
    return [path.stem for path in sorted(STATE.glob("*.unconfirmed"))]


def evidence():
    """Check that an intact export covers every release, because a full cleanup deletes the originals."""
    # Test images have another tag prefix. Signatures and attestations have no tag.
    published = {image["imageDigest"] for image in aws("ecr", "describe-images", "--repository-name", REPOSITORY)["imageDetails"]
                 if any(tag.startswith("sha-") for tag in image.get("imageTags", []))}
    if not published:
        return "The repository contains no release."
    require((STATE / "evidence.json").is_file(), f"No export contains the evidence of the {len(published)} published releases")
    saved = read("evidence.json")
    require(published <= set(saved["releases"]), "The export is older than the latest release")
    folder = Path(saved["directory"])
    require(digest_of(folder / "SHA256SUMS") == saved["manifestSha256"], f"The checksums in {folder} have changed")
    for line in (folder / "SHA256SUMS").read_text().splitlines():
        expected, name = line.split("  ", 1)
        require(digest_of(folder / name) == expected, f"{folder / name} has changed")
    return f"An intact export in {folder} covers all {len(published)} published releases."


def cluster_provider():
    if not (STATE / "cluster.started").exists():
        return "this project created no cluster"
    providers = [item["Arn"] for item in aws("iam", "list-open-id-connect-providers")["OpenIDConnectProviderList"]]
    if (STATE / "cluster.json").is_file():
        issuer = read("cluster.json")["issuer"].removeprefix("https://")
        found = [arn for arn in providers if arn.endswith("/" + issuer)]
    else:
        # An interrupted creation leaves no receipt of the issuer, but eksctl stores the cluster name in a tag.
        name = {"Key": "alpha.eksctl.io/cluster-name", "Value": PROJECT}
        found = [arn for arn in providers if f"/oidc.eks.{REGION}." in arn and name in
                 aws("iam", "list-open-id-connect-provider-tags", "--open-id-connect-provider-arn", arn)["Tags"]]
    require(not found, f"{', '.join(found)} exists in AWS")


def network(owner):
    # AWS deletes a VPC only without subnets, gateways, network interfaces, load balancers and security groups.
    require_none("Vpcs", "ec2", "describe-vpcs", "--filters", f"Name=tag:ProjectOwner,Values={owner}")
    if (STATE / "cluster.json").is_file():
        require_none("Vpcs", "ec2", "describe-vpcs", "--filters", f"Name=vpc-id,Values={read('cluster.json')['vpc']}")


def subscriptions():
    found = [item["SubscriptionArn"] for item in aws("sns", "list-subscriptions")["Subscriptions"] if item["TopicArn"] == TOPIC]
    require(not any(arn.startswith("arn:") for arn in found), "SNS still lists a confirmed subscription")
    return "SNS removes the remaining unconfirmed entry by itself" if found else None


def signing_key():
    if (STATE / "key.json").is_file():
        key = aws("kms", "describe-key", "--key-id", read("key.json")["KeyMetadata"]["Arn"], missing="NotFoundException")
        if key:
            require(key["KeyMetadata"]["KeyState"] == "PendingDeletion", "The key is not scheduled for deletion")
            return f"pending deletion until {key['KeyMetadata']['DeletionDate']}"


def scan_settings():
    if not (STATE / "scanning-set.json").is_file():
        return "this project did not change them"
    if USE == "shared" and other_repositories():
        return "kept for the other repositories in this region"

    def settings(data):
        return data["scanType"], data.get("rules") or []

    def inspector(data):
        return [account["resourceState"]["ecr"]["status"] for account in data["accounts"]]
    require(settings(aws("ecr", "get-registry-scanning-configuration")["scanningConfiguration"]) ==
            settings(read("previous-scanning.json")), "The registry settings differ from the saved settings")
    require(inspector(aws("inspector2", "batch-get-account-status", "--account-ids", ACCOUNT)) ==
            inspector(read("previous-inspector.json")), "The Inspector status differs from the saved status")


def verify(owner, scope):
    """Report each kind of resource after a cleanup. A failed lookup is a failed check."""
    require(scope in ("cluster", "full"), "Select the cleanup scope cluster or full")
    owned = f"Name=tag:ProjectOwner,Values={owner}"
    checks = {
        "EKS cluster and CloudFormation stacks": lambda: preflight("cluster"),
        "EC2 instances": lambda: require_none(
            "Reservations", "ec2", "describe-instances", "--filters", owned,
            "Name=instance-state-name,Values=pending,running,shutting-down,stopping,stopped"),
        "EBS volumes": lambda: require_none("Volumes", "ec2", "describe-volumes", "--filters", owned),
        "VPC and its network resources": lambda: network(owner),
        "IAM OIDC provider of the cluster": cluster_provider,
        "Kyverno role and policy": lambda: preflight("kyverno"),
        "CloudWatch log groups of the cluster": lambda: require_none(
            "logGroups", "logs", "describe-log-groups", "--log-group-name-prefix", f"/aws/eks/{PROJECT}/"),
    }
    if scope == "full":
        checks.update({
            "ECR repository, publishing role and key alias": lambda: preflight("publish"),
            "Signing key": signing_key,
            "EventBridge rule and SNS topic": lambda: preflight("alerts"),
            "SNS subscriptions": subscriptions,
            "Registry scan settings": scan_settings,
            "Unconfirmed creations": lambda: require(not unconfirmed(), ", ".join(unconfirmed())),
        })
    failed = 0
    for label, test in checks.items():
        try:
            detail = test()
            print(f"PASS  {label}" + (f": {detail}" if detail else ""))
        except (KeyError, ValueError, OSError, TypeError, AttributeError) as error:
            failed += 1
            print(f"FAIL  {label}: {error}")
    # The tag index also finds kinds that the checks above do not know, but it lists deleted resources for some time.
    kept = read("key.json")["KeyMetadata"]["Arn"] if (STATE / "key.json").is_file() else None
    listed = [item["ResourceARN"] for item in aws("resourcegroupstaggingapi", "get-resources", "--tag-filters",
                                                  f"Key=ProjectOwner,Values={owner}")["ResourceTagMappingList"]]
    for arn in listed:
        if arn != kept and (scope == "full" or arn.split(":")[2] in ("cloudformation", "ec2", "eks")):
            print(f"WARNING: The tag index still lists {arn}")
    require(not failed, f"{failed} of {len(checks)} cleanup checks failed")
    print(f"All {len(checks)} cleanup checks passed for the scope {scope}.")


def main():
    command, *args = sys.argv[1:]
    owner = identity(command == "init")
    if command in ("init", "identity"):
        print(owner)
    elif command == "preflight":
        preflight(*args)
    elif command == "record-cluster":
        cluster(owner, save=True)
    elif command == "connection":
        live = cluster(owner)
        authority = live["certificateAuthority"]["data"]
        require(authority, "Missing cluster certificate authority")
        print(json.dumps({"server": live["endpoint"], "certificate-authority-data": authority}))
    elif command == "check":
        print(check(args[0], owner))
    elif command == "plan":
        plan(owner, *args)
    elif command == "evidence":
        print(evidence())
    elif command == "verify":
        verify(owner, *args)
    else:
        raise ValueError("Unknown ownership operation")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError, TypeError, AttributeError) as error:
        raise SystemExit(f"Ownership check failed: {error}") from error
