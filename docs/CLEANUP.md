# Cleanup and redeployment

The cleanup removes the AWS resources and local data of this project and nothing else. The scripts select each target from the receipts in `.state`, compare it with the live resource and its ownership tags, and delete only what an approved plan lists.

| Step | Command | Changes |
| --- | --- | --- |
| [1. Pause releases](#step-1-pause-releases) | `gh variable set RELEASE_ENABLED --body false` | One GitHub variable |
| [2. Preserve the release evidence](#step-2-preserve-the-release-evidence) | `scripts/export-release-evidence.sh` | None in AWS |
| [3. Review the plan](#step-3-review-the-plan) | `scripts/cleanup.sh --scope full --preview` | None |
| [4. Delete the resources](#step-4-delete-the-resources) | `scripts/cleanup.sh --scope full --delete` | AWS |
| [5. Verify the result](#step-5-verify-the-result) | `scripts/verify-cleanup.sh --scope full` | None |
| [6. Remove local data](#step-6-remove-local-data) | `scripts/clean-local.sh --delete` | Local Docker images and temporary files |

Run the scripts from the workspace that created the resources, because only its `.state` directory contains the receipts.

## Select the scope

`cleanup.sh` and `verify-cleanup.sh` require the scope as an argument. Neither script has a default.

| Scope | Deletes | Keeps |
| --- | --- | --- |
| `cluster` | The EKS cluster with its workers, network and add-ons, and the IAM role and policy of Kyverno | The releases with their evidence, the signing key, the publishing role and the vulnerability alerts. Step 2 is unnecessary. |
| `full` | All of the above, the ECR repository with every release, the signing key, the publishing role, the EventBridge rule, the SNS topic and its subscriptions. Restores the saved scan settings. | The GitHub repository, the SonarQube Cloud project and the [shared resources of the account](#resources-that-remain) |

## Protection of other resources

- `.state/identity.json` binds the receipts to one account, region, project name, GitHub repository and account use. It contains a random owner ID, which the resources carry in the tag `ProjectOwner`.
- A target needs a receipt from its creation, the same identity in AWS and matching `Project` and `ProjectOwner` tags. A difference or a failed lookup stops the cleanup before the first deletion.
- The digest `CONFIRM_PLAN` covers the scope, every target and the receipts. A changed plan needs a new review.
- In a shared account, the cleanup never deletes the GitHub OIDC provider. It restores the scan settings only if this project changed them and no other repository exists in the region.

Never edit a receipt, reuse an owner ID or remove a start marker to force an operation.

## Step 1: Pause releases

A release that runs during the cleanup could publish another image. Disable releases and the optional promotion automation, then confirm that no run is active. The second command prints nothing in that case.

```bash
gh variable set RELEASE_ENABLED --body false
gh run list --workflow release.yml --json databaseId,status --jq '.[] | select(.status != "completed")'
```

If `AUTO_PROMOTE` exists, set it to `false` as well.

## Step 2: Preserve the release evidence

A full cleanup deletes every image together with its signature, software bill of materials (SBOM) and attestations, and AWS KMS cannot return the public key of a deleted key. Export the evidence to a private directory outside the repository, and keep a separate copy of the public key.

```bash
mkdir -p "$HOME/devsecops-archive"
install -m 0600 .state/cosign.pub "$HOME/devsecops-archive/cosign.pub"
scripts/export-release-evidence.sh "$HOME/devsecops-archive/evidence"
```

The script makes only read-only calls to AWS. It verifies the export with Cosign and records it in `.state/evidence.json`. The full cleanup deletes nothing until an intact export covers every release.

| File | Content |
| --- | --- |
| `releases.json` | Tag, digest and push time of every release |
| `<tag>/manifest.json`, `<tag>/config.json` | Image manifest and configuration, which connect the digest to the source commit |
| `<tag>/signature-*`, `<tag>/sbom-*`, `<tag>/release-*` | Signed statements as Sigstore bundles with their manifests |
| `<tag>/referrers.json` | The evidence that ECR listed for the image |
| `cosign.pub`, `SHA256SUMS` | Public key and checksums |

The export proves what was released, but it contains no image layers, so it cannot restore a deployment. It includes the AWS account ID and must stay private. The scan reports are not part of it. Download the `release-evidence` artefact of a run within its retention period of 30 days if you need them.

The verification needs no AWS access, registry or network, so it also works after the cleanup.

```bash
scripts/verify-evidence-export.sh "$HOME/devsecops-archive/evidence" "$HOME/devsecops-archive/cosign.pub"
```

**Expected result.** The last line is `Verified the signed evidence of N of N images`.

## Step 3: Review the plan

The preview changes nothing. It prints the account, the scope, a `CONFIRM_PLAN` digest and one line for each target in the order of the deletion.

```bash
scripts/show-account.sh
scripts/cleanup.sh --scope full --preview
```

Compare every target with the resources that you expect. The preview also reports a missing evidence export and [unconfirmed creations](#recover-from-an-incomplete-setup).

| Option | Effect |
| --- | --- |
| `DELETE_OIDC_PROVIDER=yes` | Adds the GitHub OIDC provider in a dedicated account if this project created it. The script refuses if another role trusts the provider. |
| `DISCARD_RELEASE_EVIDENCE=yes` | Permits the deletion of releases without an export |

Set an option for both the preview and the deletion.

## Step 4: Delete the resources

Confirm the reviewed account, project name and plan. Keep other operators from changing the resources during the cleanup, because the ownership checks and the deletions are separate AWS calls.

```bash
export CONFIRM_ACCOUNT=111122223333
export CONFIRM_DELETE=devsecops-eks
export CONFIRM_PLAN=digest-from-the-preview
scripts/cleanup.sh --scope full --delete
```

The script repeats the checks, compares the digest and verifies each target again immediately before its deletion. If it stops, read the error and start again with a new preview. Completed targets no longer appear in the plan. If the preview itself fails, [recover from the interruption](#recover-from-an-interrupted-deletion).

| Resource | Behaviour |
| --- | --- |
| EKS workers | EKS drains the managed workers and terminates them [after five minutes](https://docs.aws.amazon.com/eks/latest/userguide/delete-managed-node-group.html), even if a disruption budget blocks an eviction. |
| Signing key | KMS deletes the key after a waiting period of seven days, the minimum. Until then, an administrator can [cancel the deletion](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html). |
| SNS subscriptions | SNS [deletes the subscriptions of a deleted topic asynchronously](https://docs.aws.amazon.com/sns/latest/dg/sns-delete-subscription-topic.html), so the script removes each confirmed subscription before the topic. SNS removes an unconfirmed subscription by itself. |
| Kubeconfig | The script removes `.state/kubeconfig` after the deletion of the cluster and leaves the default kubeconfig unchanged. |

## Step 5: Verify the result

The verification searches AWS independently of the deletion commands. It prints `PASS` or `FAIL` for each check, and a failed lookup counts as a failure.

```bash
scripts/verify-cleanup.sh --scope full
```

| Check | Scope |
| --- | --- |
| EKS cluster and CloudFormation stacks | Both |
| EC2 instances and EBS volumes with the owner tag | Both |
| VPC. AWS deletes it only after its subnets, gateways, network interfaces, load balancers and security groups, so its absence covers these resources too. | Both |
| IAM OIDC provider of the cluster, Kyverno role and policy, CloudWatch log groups of the cluster | Both |
| ECR repository, publishing role and key alias | `full` |
| Signing key in the state `PendingDeletion` or absent | `full` |
| EventBridge rule, SNS topic and SNS subscriptions | `full` |
| Registry scan settings and Inspector status, compared with the saved values | `full` |
| No unconfirmed creation | `full` |

A line with `WARNING: The tag index still lists` names a resource that AWS still returns for the owner tag. AWS continues to list deleted resources for some time, and it does not list resources without tags. Check the named resource directly.

When every check passes, move the receipts to a private archive. A new setup refuses to start while old receipts exist.

```bash
scripts/verify-cleanup.sh --scope full --archive "$HOME/devsecops-archive/receipts"
```

The verification reads the receipts, so it cannot run again after this step. The state of the signing key remains available from KMS during the waiting period.

```bash
aws kms describe-key --profile devsecops --region us-east-1 \
  --key-id "$(jq -er .KeyMetadata.Arn "$HOME/devsecops-archive/receipts/key.json")" \
  --query 'KeyMetadata.[KeyState,DeletionDate]' --output text
```

### Resources that remain

| Resource | Reason |
| --- | --- |
| GitHub OIDC provider | An account can have only one, so other projects may depend on it. It grants no access without a role that trusts it. |
| Service-linked roles | AWS creates them for services such as Amazon EKS and Amazon Inspector. Other resources in the account can use them. |
| GitHub repository and SonarQube Cloud project | They contain the source, the reviews and the analysis history. Delete them separately if necessary. |

To find the roles that trust the GitHub OIDC provider, for example before its owner removes it, run the following read-only command.

```bash
aws iam list-roles --profile devsecops --region us-east-1 --output json |
  jq -r '.Roles[] | select(.AssumeRolePolicyDocument | tostring | contains("token.actions.githubusercontent.com")) | .RoleName'
```

## Step 6: Remove local data

Save the validation reports that you still need, and make sure that no validation is running. Then review the preview.

```bash
scripts/clean-local.sh --preview
scripts/clean-local.sh --delete
```

The script selects only the exact names that the project uses: images named `devsecops-local`, directories named `devsecops-host.*` and `devsecops-admission.*` in the temporary directory, and the cache `devsecops-trivy`. For an interrupted admission test and for the pinned tool images, which other projects can use too, it prints the command for each resource and leaves the decision to you.

Never use `docker system prune`, `docker image prune`, `docker volume prune` or `docker builder prune` on a computer with other projects. These commands cannot distinguish the owners, and the records of the build cache carry no project name. Docker [limits the size of the build cache](https://docs.docker.com/build/cache/garbage-collection/) by itself.

Remove the downloaded reports and the Python environment if you no longer need them.

```bash
rm -r reports
rm -r "$HOME/.venvs/devsecops-eks"
```

## Recover from an incomplete setup

A setup script writes a receipt only after AWS confirms the creation. If it stops, do not repeat it and do not remove its start marker.

1. Read the error, then run the preview for the scope `full`. It lists every resource with a receipt and prints a warning for each unconfirmed creation.
2. Search the account for the resource in the warning by its name and its `ProjectOwner` tag. A lost response can leave a resource without a receipt. After approval, delete it manually.
3. Remove the file `.state/<name>.unconfirmed` only when the resource does not exist in AWS.
4. Correct the cause, then clean up and verify with the scope `full` as described above. The archive makes room for a new setup with a new owner ID.

An interrupted cluster creation blocks the preview, because `cluster.started` exists without `cluster.json`. [Delete the remains of the cluster](#delete-the-remains-of-a-cluster), then archive its receipts.

```bash
scripts/verify-cleanup.sh --scope cluster --archive "$HOME/devsecops-archive/incomplete-cluster"
```

## Recover from an interrupted deletion

`cleanup.sh` records every completed target in `.state`. If it stops between a deletion and this record, the next preview fails, because AWS no longer returns the resource. Confirm the deletion in AWS, create the missing file and start again with a new preview.

| Target | File in `.state` |
| --- | --- |
| `cluster` | `cluster.deleted`, but only after the [deletion of its remains](#delete-the-remains-of-a-cluster) |
| `scanning` | `scanning.restored` |
| `key` | `key.deletion-scheduled` |
| Every other target | `<target>.deleted` |

### Delete the remains of a cluster

List the CloudFormation stacks of the cluster with their state and owner. Continue only if every owner equals the last line, which is the owner ID of this workspace.

```bash
(
  source scripts/common.sh; load_config; aws_guard
  aws cloudformation describe-stacks | jq -r --arg prefix "eksctl-$PROJECT_NAME-" '.Stacks[] | select(.StackName | startswith($prefix)) |
    "\(.StackName) \(.StackStatus) \([.Tags[] | select(.Key == "ProjectOwner").Value] | first)"'
  jq -r .owner "$STATE/identity.json"
)
```

After approval, delete the cluster by its name.

```bash
(
  source scripts/common.sh; load_config; aws_guard
  eksctl delete cluster --name "$PROJECT_NAME" --region "$AWS_REGION" --wait
)
```

eksctl 0.234 [cannot delete the stacks](https://github.com/eksctl-io/eksctl/issues/7450) if the control plane no longer exists. In this case, delete each listed stack with CloudFormation. Delete the stack that ends with `-cluster` last, because the others depend on it.

```bash
(
  source scripts/common.sh; load_config; aws_guard
  stack=name-of-the-stack
  aws cloudformation delete-stack --stack-name "$stack"
  aws cloudformation wait stack-delete-complete --stack-name "$stack"
)
```

If a deletion fails, the events of the stack name the resource that blocks it. If the verification still reports the IAM OIDC provider of the cluster, delete the provider by the ARN in the message.

## Create another cluster

After a cleanup with the scope `cluster`, the releases, the signing key and the alerts still exist. Archive the receipts of the deleted cluster, which `create-cluster.sh` requires.

```bash
scripts/verify-cleanup.sh --scope cluster --archive "$HOME/devsecops-archive/cluster-receipts"
```

Review `ADMIN_CIDR` and `EKS_VERSION` in `.env`. Then [create the cluster](IMPLEMENTATION-GUIDE.md#step-10-create-the-eks-cluster), install the add-ons, repeat the admission test and connect Argo CD. The approved release in Git is still in the registry, so Argo CD deploys it without a new promotion.

## Redeploy after a full cleanup

The new environment receives a new owner ID, signing key and publishing role. Keep this order, because Git still names a release that the registry no longer contains.

1. Archive the receipts with the last command of [step 5](#step-5-verify-the-result).
2. Review `.env`, especially `ADMIN_CIDR` and `EKS_VERSION`.
3. [Create the registry, signing key and publishing role](IMPLEMENTATION-GUIDE.md#step-5-create-the-registry-signing-key-and-publishing-role), then run `scripts/github-variables.sh`. It replaces the four GitHub secrets that name AWS resources.
4. [Enable the vulnerability alerts](IMPLEMENTATION-GUIDE.md#step-9-enable-the-vulnerability-alerts) and confirm the new email subscription.
5. Enable releases, [publish a new release](IMPLEMENTATION-GUIDE.md#step-7-publish-a-signed-release) and [verify it](IMPLEMENTATION-GUIDE.md#step-8-verify-the-release).
6. [Create the cluster](IMPLEMENTATION-GUIDE.md#step-10-create-the-eks-cluster), [install the add-ons](IMPLEMENTATION-GUIDE.md#step-11-install-the-cluster-add-ons) and [test the admission controls](IMPLEMENTATION-GUIDE.md#step-12-test-the-admission-controls).
7. Merge the [promotion pull request](IMPLEMENTATION-GUIDE.md#step-13-deploy-through-gitops) for the new release, then connect Argo CD with `scripts/bootstrap-gitops.sh`.

`bootstrap-gitops.sh` and `rollback.sh` refuse a release that the registry does not contain. The new cluster trusts only the new key, so it cannot admit an earlier release even if somebody restores its image.

This procedure is covered by tests with a simulated account. It has [not been run against AWS](TEST-PLAN.md#validation-coverage).
