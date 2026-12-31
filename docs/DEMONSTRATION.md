# Demonstration guide

This guide presents the running implementation to an audience. One change passes the pipeline, reaches the cluster and is rolled back. The scenarios build on each other, so keep their order.

| Scenario | Shows |
| --- | --- |
| [1. Pull request and release](#1-pull-request-and-release) | Separate validation and publication workflows |
| [2. Security gates](#2-security-gates) | Unsafe changes that cannot continue |
| [3. Signed evidence](#3-signed-evidence) | Independent verification and a detected manipulation |
| [4. Admission control](#4-admission-control) | Images that the cluster rejects |
| [5. GitOps deployment](#5-gitops-deployment) | Reviewed promotion, rolling update and self-healing |
| [6. Monitoring](#6-monitoring) | Service state, running release and an optional outage |
| [7. Rollback](#7-rollback) | Earlier release restored through Git |
| [8. Vulnerability alert](#8-vulnerability-alert) | Path from an outdated package to an email |

## Preparation

Complete the [implementation guide](IMPLEMENTATION-GUIDE.md) first.

1. Check the deployment and the monitoring. Both scripts must end with a success message.

   ```bash
   git switch main
   git pull --ff-only
   scripts/validate-deployment.sh "$(grep -o 'sha256:[0-9a-f]*' gitops/app/deployment.yaml)"
   scripts/validate-monitoring.sh
   ```

2. Publish an unsigned image for scenario 4 and note its digest. The registry deletes it after seven days.

   ```bash
   export CONFIRM_ACCOUNT=111122223333
   CONFIRM_NEGATIVE_TEST=devsecops-eks scripts/unsigned-candidate.sh
   ```

3. Define a filter that hides the account ID, because several scripts print the registry address.

   ```bash
   mask(){ sed -E 's/[0-9]{12}/ACCOUNT/g'; }
   ```

4. Start the tunnels in two further terminals, then log in to Argo CD at `https://localhost:8081` and to Grafana at `http://localhost:3000` before the audience sees the screen.

   ```bash
   scripts/kubectl.sh -n argocd port-forward svc/argocd-server 8081:443
   scripts/kubectl.sh -n monitoring port-forward svc/grafana 3000:80
   ```

Do not show `.env`, `.state`, the AWS console or the parameters of the Argo CD Application. They contain account data. Begin with the [end-to-end diagram](ARCHITECTURE.md#overview).

## 1. Pull request and release

Make a small change to the application on a new branch, for example to the description in the first line of `app/server.py`, and commit it. Then complete steps 1 and 2 of [Release and promote a change](OPERATIONS.md#release-and-promote-a-change). Open the run in a browser while it is active.

```bash
gh run view "$RUN_ID" --web
```

**Result.** GitHub blocks the merge until `checks` has passed. The merge starts a separate release workflow. The jobs `ci` and `sonar` run in parallel, `build` starts only after both have passed, and only `publish` receives AWS access. The [workflow diagram](ARCHITECTURE.md#pull-request-validation-and-release-publication) shows every gate.

## 2. Security gates

**Every scanner rejects unsafe input.** The self-test gives each scanner one clean and one unsafe example.

```bash
scripts/test-security-gates.sh
```

**A pull request with unsafe code cannot be merged.** Run the rejection test at the end of [step 6](IMPLEMENTATION-GUIDE.md#step-6-validate-the-security-gates). The check names the rule `python-unsafe-eval`, and GitHub refuses the merge.

**A release with insufficient quality is not built.** After the release of scenario 1 has finished, raise the coverage limit above the current value and start the workflow.

```bash
gh variable set MIN_COVERAGE --body 100
gh workflow run release.yml --ref main
```

**Result.** The job `sonar` prints `FAIL project coverage` and fails. GitHub skips `build` and `publish`, so no image reaches the registry. Restore the normal limit after the job has failed.

```bash
gh variable delete MIN_COVERAGE
```

## 3. Signed evidence

List the software in the image and the gate results that the signature covers.

```bash
jq -r '.components[] | select(.type == "library") | "\(.name) \(.version)"' "$REPORTS/sbom.cdx.json"
jq '{commit, qualityGate, imageScan, advisoryCheck}' "$REPORTS/release-predicate.json"
```

Then run both command blocks of [step 8](IMPLEMENTATION-GUIDE.md#step-8-verify-the-release). Append `2>&1 | mask` to the closing parenthesis of each block.

**Result.** The first block verifies the signature and both attestations in ECR. The second block rejects an altered SBOM. The private key never leaves KMS, and the public key comes from KMS instead of the pipeline.

## 4. Admission control

Ask the cluster to accept four images: the signed release, a public image, a mutable tag and the unsigned image from the preparation.

```bash
UNSIGNED_DIGEST=digest-from-the-preparation
scripts/test-admission.sh "$(jq -er .digest "$REPORTS/release.json")" "$UNSIGNED_DIGEST" 2>&1 | mask
```

**Result.** The cluster accepts only the release, and each denial names the failed policy. The test uses server-side dry runs, so no pod starts. The cluster verifies the signature itself, so write access to the registry is not enough to deploy an image.

## 5. GitOps deployment

Complete steps 4 and 5 of [Release and promote a change](OPERATIONS.md#release-and-promote-a-change). Show the two changed lines of the pull request and the synchronisation in Argo CD.

**Result.** A new pod becomes ready before an old pod stops. The pipeline has no access to the cluster, because Argo CD reads Git. Then change the Deployment manually.

```bash
scripts/kubectl.sh -n devsecops scale deployment sample --replicas=1
scripts/kubectl.sh -n devsecops get deployment sample --watch
```

**Result.** Argo CD restores the two approved replicas.

## 6. Monitoring

Open the dashboard `Sample service` in Grafana. Start a tunnel to the application in one terminal and send requests from another.

```bash
scripts/kubectl.sh -n devsecops port-forward svc/sample 8080:8080
```

```bash
for request in $(seq 300); do curl -fsS -o /dev/null http://localhost:8080/; sleep 0.1; done
```

**Result.** `Pods by image digest` shows how the new release replaced the old one. `Requests per second by pod` rises for the pod behind the tunnel. The upper row shows an available service, no missing replica and no active alert.

### Outage and recovery

This optional scenario interrupts the service. It shows that the cluster prefers an outage to an unverified image, and that the monitoring reports it.

```bash
scripts/kubectl.sh -n kyverno scale deployment kyverno-admission-controller --replicas=0
scripts/kubectl.sh -n devsecops delete pods -l app=sample
```

**Result.** No replacement pod starts, and Grafana shows the alert `SampleUnavailable`. Start Kyverno again, then complete the [recovery](OPERATIONS.md#recover-after-a-kyverno-outage).

```bash
scripts/kubectl.sh -n kyverno scale deployment kyverno-admission-controller --replicas=2
```

## 7. Rollback

Follow the [rollback procedure](OPERATIONS.md#roll-back). The second line of the commit list is the deployment that ran before scenario 5.

**Result.** The previous digest runs again. A rollback is a normal change with a review and a history. Kyverno verifies the older image again, so only a release with valid evidence can return.

## 8. Vulnerability alert

Publish a copy of the release image that lists an outdated package. The script waits for Inspector and deletes the copy.

```bash
CONFIRM_NEGATIVE_TEST=devsecops-eks scripts/test-inspector-alert.sh "$(jq -er .digest "$REPORTS/release.json")" 2>&1 | mask
```

**Result.** Inspector reports HIGH and CRITICAL findings, and one email arrives for each. The emails contain the account ID, so crop them before you show them.

## Completion

1. Close open demonstration pull requests and check that `gh variable list` contains no `MIN_COVERAGE`.
2. Stop the tunnels.
3. Follow the [cleanup guide](CLEANUP.md) if the environment is no longer needed.

If a scenario fails, see the [troubleshooting section](OPERATIONS.md#troubleshooting). If a new vulnerability blocks the pipeline, continue with the evidence of an earlier run. The [operating limits](ARCHITECTURE.md#operating-limits) describe what the implementation does not cover.
