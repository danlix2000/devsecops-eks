#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; aws_guard; confirm_account; need eksctl
: "${EKS_VERSION:?Set a Kubernetes version in standard support}" "${ADMIN_CIDR:?Set the public address of the administrator}" "${NODE_TYPE:?}"
[[ "$EKS_VERSION" =~ ^1\.[0-9]+$ ]] || die "Invalid Kubernetes version"
[[ "$ADMIN_CIDR" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/32$ ]] || die "Set ADMIN_CIDR to one IPv4 address with a /32 prefix"
[[ "$NODE_TYPE" =~ ^[a-z0-9]+\.[a-z0-9]+$ ]] || die "Invalid node type"
# The receipts of an earlier cluster would hide this cluster from the cleanup.
if compgen -G "$STATE/cluster.*" >/dev/null; then
  die "Receipts of a cluster exist. Verify its deletion and archive them with scripts/verify-cleanup.sh"
fi
[[ ! -e "$KUBECONFIG" ]] || die "Review the existing project kubeconfig"
owner_id="$(ownership init)"
ownership preflight cluster
aws eks describe-cluster-versions --cluster-versions "$EKS_VERSION" --query 'clusterVersions[0].versionStatus' --output text | grep -qx STANDARD_SUPPORT || die "EKS version is not in standard support"
# Workers use public subnets for outbound traffic. SSH is disabled.
cat > "$STATE/eksctl.yaml" <<YAML
apiVersion: eksctl.io/v1alpha5
kind: ClusterConfig
metadata:
  name: $PROJECT_NAME
  region: $AWS_REGION
  version: "$EKS_VERSION"
  tags:
    Project: $PROJECT_NAME
    ProjectOwner: "$owner_id"
iam:
  withOIDC: true
vpc:
  clusterEndpoints:
    publicAccess: true
    privateAccess: true
  publicAccessCIDRs: ["$ADMIN_CIDR"]
  nat:
    gateway: Disable
managedNodeGroups:
  - name: workers
    instanceType: $NODE_TYPE
    amiFamily: AmazonLinux2023
    desiredCapacity: 2
    minSize: 2
    maxSize: 2
    volumeSize: 20
    volumeType: gp3
    volumeEncrypted: true
    privateNetworking: false
    ssh:
      allow: false
    disableIMDSv1: true
    disablePodIMDS: true
YAML
touch "$STATE/cluster.started"
eksctl create cluster -f "$STATE/eksctl.yaml" --write-kubeconfig=false
ownership record-cluster
write_kubeconfig
cluster_guard
"${KUBECTL[@]}" wait node --all --for=condition=Ready --timeout=10m
"${KUBECTL[@]}" get nodes -o wide
