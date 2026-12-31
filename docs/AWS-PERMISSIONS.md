# AWS permissions

This guide lists every AWS permission that the project uses, with its principal and resource scope. The [service authorisation reference](https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html) defines the actions and the resource types that they support. Update this guide when a script adds an AWS call.

## Workload roles

| Principal | Trusted identity | Permissions |
| --- | --- | --- |
| Publishing role | The GitHub `release` environment job on `main` | Push images and evidence to the ECR repository, read them and use the signing key |
| Kyverno role | The Kyverno service account in the project cluster | Read the ECR repository |

### Publishing role

The [setup script](../scripts/aws-prerequisites.sh) renders the trust and permission policies into `.state/github-trust.json` and `.state/publish-policy.json`.

| Statement | Resource | Actions | Used by |
| --- | --- | --- | --- |
| `Authenticate` | `*` | `ecr:GetAuthorizationToken` | Registry login |
| `PublishRelease` | Application repository | `ecr:BatchCheckLayerAvailability`, `ecr:InitiateLayerUpload`, `ecr:UploadLayerPart`, `ecr:CompleteLayerUpload`, `ecr:PutImage` | `docker push`, and Cosign to store bundles |
| `PublishRelease` | Application repository | `ecr:BatchGetImage` | Cosign, to read the image manifest and list referrers |
| `PublishRelease` | Application repository | `ecr:GetDownloadUrlForLayer` | Cosign, to download bundles for verification |
| `PublishRelease` | Application repository | `ecr:DescribeImages` | Comparison of the push digest with ECR |
| `SignReleases` | Signing key | `kms:DescribeKey`, `kms:GetPublicKey`, `kms:Sign` | Cosign with the KMS key |

The role cannot delete images, change repository settings, manage the key or access EKS.

The trust policy uses `StringEquals` for every claim, so a token must match all of the following values. AWS documents these [condition keys for GitHub](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html).

| Claim | Required value | Purpose |
| --- | --- | --- |
| `aud` | `sts.amazonaws.com` | Rejects tokens issued for another service. |
| `sub` | The exact repository and `environment:release` | Rejects other repositories, environments and jobs without the environment. |
| `ref` | `refs/heads/main` | Rejects other branches and tags, even if the environment rules in GitHub change. |
| `repository_id`, `repository_owner_id` | The numeric IDs from GitHub | Reject a repository that reuses the names after a rename or deletion. |

### Signing key

The key policy separates administration from signing. IAM policies in the account can delegate the administrative actions, which exclude `kms:Sign` and `kms:CreateGrant`. Only the publishing role can sign, and its own IAM policy must also allow the action. An administrator who can change the key policy can remove this restriction, so review `PutKeyPolicy` events in CloudTrail.

### Kyverno role

The [add-on installer](../scripts/install-addons.sh) grants `ecr:GetAuthorizationToken` on `*`, and `ecr:BatchGetImage` and `ecr:GetDownloadUrlForLayer` on the application repository. The role has no write access. Worker nodes pull images through their own node role.

## Operator

Use a short-lived administrative session in a dedicated account. In a [shared account](#shared-accounts), use a narrower policy based on this table. The value of `PROJECT_NAME` prefixes every resource name.

| Scripts | Actions | Resource |
| --- | --- | --- |
| All scripts that contact AWS | `sts:GetCallerIdentity` | `*` |
| `aws-prerequisites.sh` | `ecr:DescribeRepositories`, `ecr:CreateRepository`, `ecr:TagResource`, `ecr:ListTagsForResource`, `ecr:PutLifecyclePolicy` | Application repository |
| `aws-prerequisites.sh` | `kms:CreateKey`, `kms:ListAliases` | `*` |
| `aws-prerequisites.sh` | `kms:TagResource`, `kms:PutKeyPolicy`, `kms:CreateAlias`, `kms:GetPublicKey`, `kms:ListResourceTags` | Signing key and alias |
| `aws-prerequisites.sh` | `iam:GetRole`, `iam:CreateRole`, `iam:TagRole`, `iam:PutRolePolicy`, `iam:ListRoleTags` | Publishing role |
| `aws-prerequisites.sh` | `iam:GetOpenIDConnectProvider`, `iam:CreateOpenIDConnectProvider`, `iam:TagOpenIDConnectProvider` | GitHub OIDC provider |
| `unsigned-candidate.sh`, `test-inspector-alert.sh`, release verification | `ecr:GetAuthorizationToken` | `*` |
| `unsigned-candidate.sh`, `test-inspector-alert.sh`, release verification | The upload actions of the publishing role, `ecr:DescribeImages`, `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer` | Application repository |
| `test-inspector-alert.sh` | `ecr:BatchDeleteImage` | Application repository |
| `test-inspector-alert.sh` | `sns:ListSubscriptionsByTopic` | Project topic |
| `test-inspector-alert.sh` | `inspector2:ListFindings` | `*` |
| `inspector-alerts.sh`, `cleanup.sh` | `ecr:GetRegistryScanningConfiguration`, `ecr:PutRegistryScanningConfiguration` | `*` |
| `inspector-alerts.sh`, `cleanup.sh` in a shared account | `ecr:DescribeRepositories` | `*` |
| `inspector-alerts.sh` | `inspector2:BatchGetAccountStatus`, `inspector2:Enable` | `*` |
| `cleanup.sh` | `inspector2:Disable` | `*` |
| `inspector-alerts.sh` | `iam:CreateServiceLinkedRole` | Inspector service-linked role |
| `inspector-alerts.sh` | `sns:GetTopicAttributes`, `sns:CreateTopic`, `sns:TagResource`, `sns:ListTagsForResource`, `sns:SetTopicAttributes`, `sns:Subscribe` | Project topic |
| `inspector-alerts.sh` | `events:DescribeRule`, `events:PutRule`, `events:TagResource`, `events:ListTagsForResource`, `events:PutTargets` | Project rule |
| `test-inspector-pattern.sh` | `events:TestEventPattern` | `*` |
| Manual checks in the guides | `inspector2:ListCoverage`, `inspector2:GetConfiguration` | `*` |
| Manual change of the scan period | `inspector2:UpdateConfiguration` | `*` |
| Manual change of the administrator address | `eks:UpdateClusterConfig` | Project cluster |
| Manual deletion of the remains of a cluster | `cloudformation:DescribeStacks`, `cloudformation:DeleteStack` | Stacks of the project |
| `create-cluster.sh`, `show-account.sh` | `eks:DescribeClusterVersions`, `cloudformation:ListStacks` | `*` |
| All cluster scripts | `eks:DescribeCluster` | Project cluster |
| `create-cluster.sh`, `install-addons.sh`, `cleanup.sh` | The [minimum IAM policies for eksctl](https://docs.aws.amazon.com/eks/latest/eksctl/minimum-iam-policies.html) | As documented |
| `install-addons.sh` | `iam:GetPolicy`, `iam:CreatePolicy`, `iam:TagPolicy`, `iam:ListPolicyTags` | Kyverno policy |
| `cleanup.sh` | `ecr:DeleteRepository`, `kms:DeleteAlias`, `kms:ScheduleKeyDeletion`, `iam:DeleteRolePolicy`, `iam:DeleteRole`, `iam:DeletePolicy`, `iam:DeleteOpenIDConnectProvider`, `events:RemoveTargets`, `events:DeleteRule`, `sns:DeleteTopic` | The verified resource |
| `cleanup.sh` | `sns:ListSubscriptionsByTopic`, `sns:Unsubscribe` | Project topic and its subscriptions |
| `cleanup.sh` | `iam:ListRoles` | `*` |
| `export-release-evidence.sh`, `cleanup.sh` | `ecr:DescribeImages`, `ecr:GetDownloadUrlForLayer` and `ecr:BatchGetImage`, which also authorises `ecr:ListImageReferrers` | Application repository |
| `export-release-evidence.sh` | `kms:GetPublicKey`, `kms:ListResourceTags` | Signing key |
| `verify-cleanup.sh` | `ec2:DescribeInstances`, `ec2:DescribeVolumes`, `ec2:DescribeVpcs`, `logs:DescribeLogGroups`, `iam:ListOpenIDConnectProviders`, `iam:ListOpenIDConnectProviderTags`, `sns:ListSubscriptions`, `tag:GetResources` | `*` |
| `verify-cleanup.sh` | `kms:DescribeKey` | Signing key |
| `verify-cleanup.sh` | The lookups that the setup scripts use to find existing resources, `ecr:GetRegistryScanningConfiguration`, `inspector2:BatchGetAccountStatus` | As listed above |

## Shared accounts

With `ACCOUNT_USE=shared`, the scripts protect the resources and settings of other projects.

| Resource | Protection |
| --- | --- |
| GitHub OIDC provider | The setup reuses an existing provider with the audience `sts.amazonaws.com`. It creates a missing provider only on request. No script changes or deletes it. The publishing role has its own trust policy. |
| ECR and Inspector scanning | The alert setup requires registry rules that cover the application repository, and never changes them. If the registry uses basic scanning, it can activate Inspector for ECR only. This needs `ENABLE_INSPECTOR_ECR=yes` and a region without a repository of another project. Cleanup reverses only this change, under the same condition. |
| Other resources | Setup stops if a project resource name is already in use. Cleanup deletes only resources with a matching receipt, identity and ownership tags. |

The owner of the GitHub OIDC provider can still remove it, which stops releases. Agree on any change to the provider or the scanning rules with that owner.

If the account has no GitHub OIDC provider, setup stops before it creates any resource. An account can have only one, so first agree on its creation with the other projects. Then set `CREATE_OIDC_PROVIDER=yes` for the setup. The new provider has no ownership tags or receipt of this project. All projects can use it, and cleanup never removes it.

```bash
CREATE_OIDC_PROVIDER=yes scripts/aws-prerequisites.sh
```

Do not grant the operator the following actions in a shared account, because no script needs them there: `iam:TagOpenIDConnectProvider`, `iam:DeleteOpenIDConnectProvider` and `ecr:PutRegistryScanningConfiguration`. Grant `inspector2:Enable`, `inspector2:Disable` and `iam:CreateServiceLinkedRole` for Inspector only while activating or deactivating ECR scanning. Grant `iam:CreateOpenIDConnectProvider` for the GitHub provider only while creating it. If `eksctl` creates a cluster, it needs this action and related ones for the provider of that cluster. Limit them to `oidc.eks.*` provider names.

The scripts are a safeguard against mistakes. Only IAM policies can prevent an operator from changing unrelated resources.

## Wildcard resources

IAM supports no resource type for the following actions, so a policy must use `*`. Each action either reads data or changes an account-level setting. Only `ecr:GetAuthorizationToken` belongs to a workload role.

| Action | Reason for use |
| --- | --- |
| `ecr:GetAuthorizationToken` | The token covers the registry. The repository statements limit what the holder can access. |
| `ecr:GetRegistryScanningConfiguration`, `ecr:PutRegistryScanningConfiguration` | Scanning is a registry-wide setting. |
| `kms:CreateKey`, `kms:ListAliases` | The key does not exist yet, and aliases are listed for the account. |
| `iam:ListRoles` | Cleanup checks whether another role trusts the GitHub OIDC provider. |
| `ec2:DescribeInstances`, `ec2:DescribeVolumes`, `ec2:DescribeVpcs`, `logs:DescribeLogGroups`, `iam:ListOpenIDConnectProviders`, `sns:ListSubscriptions`, `tag:GetResources` | The verification of a cleanup searches the account for remaining resources. |
| `cloudformation:ListStacks`, `eks:DescribeClusterVersions`, `events:TestEventPattern`, `sts:GetCallerIdentity` | Read-only checks without a target resource. |
| `inspector2:BatchGetAccountStatus`, `inspector2:Enable`, `inspector2:Disable`, `inspector2:ListFindings`, `inspector2:ListCoverage`, `inspector2:GetConfiguration`, `inspector2:UpdateConfiguration` | Inspector works at account level. |

The statements in the KMS key policy also use `*`, which refers only to the key that holds the policy.
