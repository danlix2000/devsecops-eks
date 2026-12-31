# Operations guide

This guide covers the recurring operations of an environment that the [implementation guide](IMPLEMENTATION-GUIDE.md) has created. Activate the Python environment and log in to AWS before you start.

| Operation | Purpose |
| --- | --- |
| [Release and promote a change](#release-and-promote-a-change) | Deploy a new version through the complete pipeline |
| [Roll back](#roll-back) | Restore an earlier approved release |
| [Respond to a vulnerability alert](#respond-to-a-vulnerability-alert) | Replace an affected release |
| [Pause and resume releases](#pause-and-resume-releases) | Stop publication without a change to the workflows |
| [Automate the promotion pull request](#automate-the-promotion-pull-request) | Let the pipeline propose a verified release |
| [Recover after a Kyverno outage](#recover-after-a-kyverno-outage) | Restore denied pods |
| [Change the administrator address](#change-the-administrator-address) | Regain access to the Kubernetes API |
| [Retire a release](#retire-a-release) | Delete one image with its evidence |
| [Troubleshooting](#troubleshooting) | Find the cause of a failed operation |

![Release promotion and rollback](diagrams/promotion-and-rollback.png)

## Release and promote a change

1. Commit the change on a branch and merge it through a pull request. The merge starts the release workflow.

   ```bash
   git push -u origin HEAD
   gh pr create --fill
   gh pr checks --watch
   gh pr merge --squash --delete-branch
   ```

2. Select the run of the merged commit, wait for its result and download the evidence into a directory for this run.

   ```bash
   git switch main
   git pull --ff-only
   COMMIT="$(git rev-parse HEAD)"
   RUN_ID="$(gh run list --workflow release.yml --commit "$COMMIT" --event push --limit 1 --json databaseId --jq '.[].databaseId')"
   gh run watch "${RUN_ID:?GitHub has not registered the run yet. Repeat the previous command.}" --exit-status
   REPORTS="reports/$RUN_ID"
   gh run download "$RUN_ID" -n release-evidence -D "$REPORTS"
   ```

3. [Verify the release](IMPLEMENTATION-GUIDE.md#step-8-verify-the-release) with the independently exported public key.
4. Create the promotion pull request, review the digest, the source commit and the Inspector findings, then merge. Do this before the next change to `main`. A later change outside `docs/` supersedes the release, and the script then refuses the promotion.

   ```bash
   scripts/promote.sh "$REPORTS/release.json"
   gh pr diff
   gh pr checks --watch
   gh pr merge --squash --delete-branch
   ```

5. Watch the rollout, stop the watch with Ctrl+C and check the result.

   ```bash
   scripts/kubectl.sh -n devsecops get pods --watch
   scripts/validate-deployment.sh "$(jq -er .digest "$REPORTS/release.json")"
   ```

Argo CD reads Git every minute and starts the rolling update. Kubernetes starts one new pod, waits until it is ready and only then stops an old pod. The dashboard shows two available replicas while the new image digest replaces the old one.

![Rolling update in the Grafana dashboard](images/grafana-dashboard.png)

| Setting in [deployment.yaml](../gitops/app/deployment.yaml) and [pdb.yaml](../gitops/app/pdb.yaml) | Effect |
| --- | --- |
| `maxUnavailable: 0` and `maxSurge: 1` | Both replicas remain available during the update. |
| `minReadySeconds: 10` | A new pod must stay ready for ten seconds before the update continues. |
| Startup, readiness and liveness probes | Traffic reaches only pods that respond. |
| `preStop` delay of five seconds | A stopping pod serves requests until the Service no longer selects it. |
| Disruption budget | At least one replica remains during planned maintenance. |

These settings cover planned updates while both workers are available. They do not guarantee uninterrupted service during every failure. See the [operating limits](ARCHITECTURE.md#operating-limits).

## Roll back

A rollback restores an earlier approved state through the same reviewed path. The old image keeps its signature and passes the same admission checks. Do not undo a rollout directly in Kubernetes, because Argo CD would restore the state from Git.

Find the commit that deployed the earlier release, then pass its ID to the script.

```bash
git switch main
git pull --ff-only
git log --oneline -- gitops/app/deployment.yaml
scripts/rollback.sh commit-from-the-list
```

The script accepts only a commit of `main` whose release still exists in the registry. Before you merge, [repeat the advisory check](DEPENDENCIES.md#advisory-coverage) for the older release if its evidence is still available, because new vulnerabilities may affect it. Confirm that the pull request changes only the digest and the source commit.

```bash
gh pr diff
gh pr checks --watch
gh pr merge --squash --delete-branch
```

**Verify.** Pass the restored digest to the deployment check.

```bash
git switch main
git pull --ff-only
scripts/validate-deployment.sh "$(grep -o 'sha256:[0-9a-f]*' gitops/app/deployment.yaml)"
```

## Respond to a vulnerability alert

An alert changes nothing in the cluster. The affected release continues to run until an operator replaces it.

1. Compare the image digest in the email with the approved release.

   ```bash
   git switch main
   git pull --ff-only
   grep -o 'sha256:[0-9a-f]*' gitops/app/deployment.yaml
   ```

2. Read [all active findings](TEST-PLAN.md#inspector-and-notifications) of this digest.
3. Update the [affected package](DEPENDENCIES.md#package-update) or the [base image](DEPENDENCIES.md#changing-the-base-image), then [release and promote the change](#release-and-promote-a-change). The release gates reject the new image if it still contains the vulnerability.
4. If an earlier release does not contain the affected component, a [rollback](#roll-back) can replace the image first.

## Pause and resume releases

The variable `RELEASE_ENABLED` decides whether a merge into `main` uses AWS. Any value other than `true` pauses releases without a change to the workflow files. A merge then still starts the release workflow, but GitHub skips its jobs. Pull requests keep running every check, and all secrets and variables stay in place.

```bash
gh variable set RELEASE_ENABLED --body false
gh variable get RELEASE_ENABLED
```

Set the variable to `true` only while the registry, the signing key and the publishing role exist. After a full cleanup, the secrets in GitHub name deleted resources, so follow the [redeployment procedure](CLEANUP.md#redeploy-after-a-full-cleanup) first.

## Automate the promotion pull request

The release workflow can open the promotion pull request itself. A person still reviews and merges it. The tests cover this job with simulated tools only.

1. Install a dedicated GitHub App on this repository only. Grant it write access to repository contents and pull requests, but no bypass of the branch protection.
2. Create the environment `gitops-promotion`, restrict it to `main` and store the private key of the App in its secret `GITOPS_APP_PRIVATE_KEY`.
3. Set the repository variables `GITOPS_APP_ID` and `AUTO_PROMOTE=true`.

## Recover after a Kyverno outage

While Kyverno is unavailable, the API server denies every new application pod. Running pods continue. Kubernetes doubles the delay after each denied pod, so pods can stay missing for several minutes after Kyverno has recovered. A restart of the Deployment creates them immediately, and Argo CD does not treat it as drift.

```bash
scripts/kubectl.sh -n kyverno rollout status deployment/kyverno-admission-controller
scripts/kubectl.sh -n devsecops rollout restart deployment/sample
scripts/kubectl.sh -n devsecops rollout status deployment/sample
```

## Change the administrator address

Only the address in `ADMIN_CIDR` reaches the public Kubernetes API endpoint. After a change of your public address, update the value in `.env` and send it to EKS.

```bash
(
  source scripts/common.sh; load_config; aws_guard
  ownership check cluster
  aws eks update-cluster-config --name "$PROJECT_NAME" \
    --resources-vpc-config "endpointPublicAccess=true,endpointPrivateAccess=true,publicAccessCidrs=$ADMIN_CIDR"
)
```

EKS applies the change asynchronously. Repeat `scripts/kubectl.sh get nodes` until it answers.

## Retire a release

Releases never expire automatically, because ECR cannot determine which of them are deployed or needed for a rollback. Before you delete one, confirm that neither the current manifest nor a rollback target uses its digest, and [export the evidence](CLEANUP.md#step-2-preserve-the-release-evidence).

```bash
(
  source scripts/common.sh; load_config; aws_guard
  ownership check app-repo
  aws ecr batch-delete-image --repository-name "$APP_REPO" --image-ids imageDigest=digest-of-the-release
)
```

ECR removes the signature and attestations of the deleted image [within 24 hours](https://docs.aws.amazon.com/AmazonECR/latest/userguide/LifecyclePolicies.html).

## Troubleshooting

### Local checks and GitHub

| Symptom | Cause and solution |
| --- | --- |
| `Install the locked development packages in a virtual environment` | Activate the environment from [step 1](IMPLEMENTATION-GUIDE.md#step-1-prepare-the-workstation). |
| A script stops without a message of its own | The last command failed. Confirm the session with `scripts/show-account.sh`, then repeat the script. Do not trace scripts with `bash -x`, because the output would contain tokens and passwords. |
| `no checks reported` directly after opening a pull request | GitHub has not registered the checks yet. Repeat `gh pr checks --watch` after a few seconds. |
| `gh pr merge` cannot merge a change to a workflow | The token lacks a scope. Run `gh auth refresh --scopes workflow`. |
| The release workflow is skipped | [Releases are paused](#pause-and-resume-releases), or the change affects only `docs/` or `gitops/`. |
| `The quality gate failed` or `The project measures do not meet the limits` | Read the lines with `FAIL` in the job `sonar`, then correct the code or add tests. Do not lower the limit. |
| The advisory check reports a HIGH or unrated advisory | A new vulnerability affects the base image. Update the [package or image](DEPENDENCIES.md#package-update). |
| Dependabot pull requests for `coverage` or `PyYAML` fail | Dependabot does not select the two required hashes. [Update them manually](DEPENDENCIES.md#python-packages). |

### AWS and release

| Symptom | Cause and solution |
| --- | --- |
| `Wrong AWS account` or an expired token | The profile in `.env` points to another account, or the session ended. Run `aws sso login` for this profile. |
| `A setup has already started` or `Creation not confirmed` | An earlier run stopped. Follow the [recovery procedure](CLEANUP.md#recover-from-an-incomplete-setup). |
| `Not authorized to perform sts:AssumeRoleWithWebIdentity` in the publish job | The identity of the repository differs from the trust policy. Compare the output of `scripts/github-claims.sh` with `.state/github-trust.json`. A repository that was deleted and created again has another numeric ID. |
| `Invalid build evidence: Unexpected release identity` | Only the failed jobs were repeated, so the build and publish attempts differ. Repeat the complete workflow with `gh run rerun "$RUN_ID"`. |
| `Invalid release evidence` | A report does not match the signed statement. Download the evidence of the correct run into a new directory. |
| No alert email | Confirm the subscription, then run the [alert test](TEST-PLAN.md#inspector-and-notifications). |
| Inspector reports `UNSUPPORTED_MEDIA_TYPE` | This is normal for the signature and attestations, because they are not images. |

### Cluster and deployment

| Symptom | Cause and solution |
| --- | --- |
| `scripts/kubectl.sh` reaches no server | [The public address of the operator changed](#change-the-administrator-address). |
| `The project kubeconfig does not match the verified cluster` | Rebuild it with `scripts/write-kubeconfig.sh`. |
| `Receipts of a cluster exist` | Verify the deletion of the earlier cluster and [archive its receipts](CLEANUP.md#create-another-cluster). After an interrupted creation, first follow the [recovery procedure](CLEANUP.md#recover-from-an-incomplete-setup). |
| `eksctl create cluster` or `eksctl delete cluster` stops | Read the error and the events of the CloudFormation stacks, then [delete the remains of the cluster](CLEANUP.md#delete-the-remains-of-a-cluster). |
| `The ECR repository does not contain the release` | Git names a release of a deleted environment. Publish and promote a new one, as the [redeployment procedure](CLEANUP.md#redeploy-after-a-full-cleanup) describes. |
| Argo CD shows no new pods | Read `scripts/kubectl.sh -n devsecops describe replicaset`. A denial by Kyverno names the missing evidence. |
| `Release superseded by changes on main` | `main` changed after the release. Publish a new release and promote that one. |
| `Clean working tree required` | Commit or remove local changes. Keep evidence in the ignored directory `reports/`. |
| A pod stays `Pending` while one worker is unavailable | Each `t3a.medium` worker runs at most 17 pods, and the remaining worker is full. The pod starts when the other worker returns. |
| Pods stay missing after Kyverno has recovered | Restart the Deployment, as described in [Recover after a Kyverno outage](#recover-after-a-kyverno-outage). |
| Grafana shows no data after a restart | Prometheus lost its temporary data. New values appear after one minute. |
