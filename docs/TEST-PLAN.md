# Validation guide

This guide defines the checks and acceptance criteria for a release and its environment. Record the commit, run ID, attempt, image digest, expected result and actual result in a private evidence store outside the repository. Redact credentials, tokens and account data. Stop the release if a required check fails or cannot run.

## Validation coverage

Three kinds of validation support this implementation. A result of one kind does not replace another.

- **Simulated:** the offline tests replace AWS, GitHub, Kubernetes and the scanners with controlled responses.
- **Live local:** the real tools run on a workstation, including Docker, the scanners, Cosign and a temporary Kind cluster.
- **Live service:** the workflows, SonarQube Cloud and the AWS resources ran in a reference environment, which has been removed.

| Area | Simulated | Live local | Live service |
| --- | --- | --- | --- |
| Source gates | Scanner responses and exit codes | Every scanner with clean and unsafe input | Every pull request and release. A pull request with an unsafe change failed and could not be merged. |
| Quality gate | Server responses and limits | Not applicable | Passed with 93.8% coverage. A raised coverage limit stopped a release before its build. |
| Build, scans and SBOM | Altered archives and reports | Complete build, runtime checks, scans and altered evidence | Four releases. The advisory check stopped one run because of a new vulnerability. |
| OIDC trust and IAM | Accepted and rejected claims for the rendered policies | Not applicable | The publish job received temporary credentials. AWS denied a token from another branch. |
| Signing and verification | Comparison of the signed claims | Temporary keys and a local registry | AWS KMS signatures, read and verified from ECR for all four releases. An altered SBOM was rejected. |
| Tag immutability | Setup of the repository | Not applicable | ECR rejected another manifest under an existing tag. |
| Admission control | Rendered policies | Every rejection and failure case in Kind | EKS admitted the signed releases. It denied external, mutable, unsigned, untrusted and incompletely attested images, and every new pod while Kyverno was stopped. |
| Promotion and rollback | Local Git repositories | Manifests in Kind | Two rolling updates and one rollback under continuous requests without a failed request. Argo CD reverted a manual change. |
| Vulnerability alerts | Setup, refusals and event patterns | Not applicable | Test images caused genuine HIGH and CRITICAL findings. In a temporary queue, each of 48 findings caused exactly one notification. SNS reported the delivery to the email subscription, but the mailbox was not checked. |
| Monitoring | Structure of the dashboard and rules | Syntax of the rules | All dashboard queries returned data. `SampleUnavailable` fired during a controlled outage and cleared afterwards. |
| Cleanup and redeployment | Both scopes, evidence export, verification, archive and a new setup | Verification of exported release evidence without a network | Full cleanup of every project resource, followed by an independent search of the account |

The following scenarios have not been tested against live services:

- A new setup after a full cleanup, and a cleanup with the scope `cluster`.
- The evidence export, the subscription removal and the cleanup verification in their current form. The live cleanup used separate commands for them.
- The optional promotion job with a GitHub App.
- An abrupt loss of a worker, an unavailable ECR registry and withdrawn evidence on EKS.
- The long-term retention of signed evidence in ECR.

The setup and cleanup scripts were revised after the live validation. Repeat the acceptance checks of this guide in every new environment.

## Local checks

[Prepare the workstation](IMPLEMENTATION-GUIDE.md#step-1-prepare-the-workstation), then work from the repository root. Use the same locked Python dependencies for each command.

| Check | Acceptance criterion |
| --- | --- |
| `scripts/assert-locks.sh` | Remote actions have full commit IDs, image digests match permitted registries and the Python manifests contain the expected packages and hashes. |
| `make test-offline` | All tests without a network socket pass. They cover the application handlers, the scripts, scanner responses, release integrity, AWS setup and permissions, shared account protection, GitOps, cleanup and the documentation links. |
| `make test` | The complete suite passes, including HTTP requests to the loopback listener. |

A socket permission error requires a host that permits IPv4 loopback. Simulated commands cannot confirm live IAM permissions, registry responses or cluster behaviour.

## Host validation

Use a clean, full Git checkout that contains the reviewed changes and its own `.git` directory. The host needs Linux x86-64 with glibc, standard CPython 3.13.18 with `venv` and `ensurepip`, the [local tools](IMPLEMENTATION-GUIDE.md#step-1-prepare-the-workstation), a local Linux amd64 Docker engine, IPv4 loopback and access to GitHub, PyPI, Docker Hub, GHCR and the Trivy database registries.

```bash
scripts/validate-on-host.sh --preflight &&
  scripts/validate-on-host.sh
```

Preflight checks the checkout, tools, interpreter, temporary directory, loopback listener, DNS and Docker engine without a download. The full run repeats these checks, resolves the Cosign installer tag upstream and downloads the locked CPython 3.12 and 3.13 wheels with hash checking. It installs the 3.13 wheels in a new virtual environment and runs both test targets.

The script then pulls the pinned base and scanner images, checks their platform, refreshes both Trivy databases and runs the [source security gates](#source-security-gates). It stops on the first failure and needs no AWS credentials. The printed private directory in the temporary directory contains the environment, wheels and Trivy cache. [Remove it](CLEANUP.md#step-6-remove-local-data) after you have saved the results.

## Source security gates

Use a checkout with full history. [Verify dependency sources](DEPENDENCIES.md) before running the scanners.

```bash
scripts/refresh-trivy-db.sh
scripts/test-security-gates.sh
scripts/source-checks.sh
```

Require both Trivy databases to be current. Check DNS, registry access, Docker permissions and the system clock if the refresh fails. Keep updates and security gates enabled.

| Scanner | Clean input | Required rejection |
| --- | --- | --- |
| Semgrep | Integer conversion in a scanned Python file | Unsafe evaluation triggers `python-unsafe-eval`. |
| Trivy dependency scan | Both locked packages appear in the inventory. | A vulnerable requests manifest produces a HIGH or CRITICAL finding. |
| Gitleaks | A clean local Git commit | A synthetic token in the next commit triggers `github-pat`. |
| Trivy secret scan | A file without a token | The synthetic token triggers `github-pat`. |

The self-test checks exit codes and report contents. Never run the unsafe code or install the vulnerable package. A crash, missing report or empty package inventory fails the validation.

The source script runs the HTTP suite, checks the application against [local Semgrep rules](../platform/semgrep.yml), scans the Git history and checks the file system for vulnerabilities, misconfiguration and secrets. The Trivy inventory must match the locked Python packages.

## Container validation

Use the [host prerequisites](#host-validation), curl and Docker Buildx. Commit the reviewed changes locally, because the script requires a clean checkout. No push is required. The advisory check also needs access to the [advisory sources](DEPENDENCIES.md#advisory-coverage).

```bash
scripts/validate-on-host.sh --preflight &&
  scripts/validate-on-host.sh --container
```

The container option runs the host and source checks, then builds for Linux amd64 from the pinned Python image. The local tag uses the checked-out commit, a local run number and attempt 1. The script removes the test container, leaves the image in the local Docker store and keeps `container-validation.log`, `build-output` and `reports/` in the printed private directory.

| Boundary | Required evidence |
| --- | --- |
| Build | The build stage extends the pinned base layers. The final image inherits none of them and [matches the build stage](DEPENDENCIES.md#runtime-image) apart from the application files. The platform, revision and version labels match the expected build. |
| Runtime | PID 1 runs as UID and GID 10001 with no effective or bounding capabilities. The root file system is read-only and new privileges are disabled. The published port binds to IPv4 loopback. The image has no shell, package manager, installed Python distributions or [removed native modules](DEPENDENCIES.md#runtime-image). |
| Shutdown | The application exits with status 0 within 20 seconds of SIGTERM. A forced stop returns status 137 and fails the build. |
| HTTP | Docker reports healthy. Both `/readyz` and `/healthz` return the expected status. The home page identifies the commit and `/metrics` exposes the request counter. |
| Vulnerabilities | Trivy scans the saved archive with `--input`. Any reported HIGH or CRITICAL vulnerability, including an unfixed one, stops the build. Missing OS package evidence, an unsupported OS release or an unexpected application package also fails the validation. |
| Advisories | The [advisory check](DEPENDENCIES.md#advisory-coverage) reports no HIGH, CRITICAL or unrated advisory for the Alpine packages and CPython. The report must match the image ID, interpreter version and scanned packages. A [reviewed fix](DEPENDENCIES.md#reviewed-fixes) must match its record and the installed package version. |
| Inventory | A separate [CycloneDX export](https://trivy.dev/docs/latest/supply-chain/sbom/) reads the same archive. The verifier checks the [1.7 header](https://cyclonedx.org/docs/1.7/json/), container identity, unique component references and coverage of scanned OS package URLs. It does not perform a full JSON Schema validation. |
| Integrity | The digest in `build-output` must match the SHA-256 of `reports/SHA256SUMS`. Its fixed entries cover `image.tar`, `image-scan.json`, `sbom.cdx.json`, `build.json` and `advisories.json`. |

If Trivy logs `Third-party SBOM may lead to inaccurate vulnerability detection`, a layer contains an SBOM from another publisher, such as the CycloneDX file supplied with pip. Find and remove the component that introduced it. The verifier accepts OS packages only, so entries from that file cannot enter the evidence.

Use `docker exec` with `python -I -c` to inspect a running container, because the image has no shell.

The [negative tests](../scripts/test-build-integrity.sh) alter a private copy of each file in turn, including the checksum manifest. Each change must fail the corresponding integrity check, and the original evidence must still pass afterwards. Keep the original manifest digest separately from the reports. A digest recomputed from a suspect transfer cannot establish its integrity.

## Local admission test

This test signs a verified local build and evaluates the production policies in a real cluster. It needs Kind 0.33.0, kubectl, Helm 4, Docker, OpenSSL and the build tools, with access to the image registries and the Kyverno chart repository. It uses no AWS credentials and publishes nothing.

Pass the `reports` directory and manifest digest printed by the [container validation](#container-validation).

```bash
scripts/test-local-admission.sh "${REPORTS:?Set the reports directory}" "${MANIFEST_SHA256:?Set the manifest digest}"
```

The script creates a Kind cluster and two Docker networks. Their shared random name starts with `devsecops-eks-admission-`. It uses its own kubeconfig, a TLS registry on loopback and signing keys that exist only during the test. Cosign runs on a network without Internet access. The registry name contains the AWS documentation account ID and resolves only to the local container.

| Area | Required result |
| --- | --- |
| Independent verification | The public key verifies the signed release. Another key, an unsigned image, an altered attestation and any changed report fail. |
| Signature | The signed image and a signed image index are admitted. An unsigned image, a signature from another key and an image with attestations but no signature are denied. |
| Attestations | A missing SBOM or release attestation, an SBOM for another image, altered evidence and conflicting release attestations are denied. |
| Release claims | A failed or missing gate result and a claim for another digest are denied. |
| References | A mutable tag, a tag combined with a digest, another registry or repository and an image volume are denied. |
| Workloads | The GitOps manifests deploy and become ready with the signed image after the test adds the registry address as Argo CD does. An unsigned Deployment, init container or ephemeral container is denied. |
| Availability | Signed images are admitted and unsigned images are denied while one of two Kyverno replicas restarts. |
| Fail-closed behaviour | Pods are denied when evidence is withdrawn, the registry or webhook is unavailable, Kyverno is stopped or a policy is deleted. Other namespaces remain available and admission recovers afterwards. |

Each denial must contain the expected reason, so an unrelated error fails the test. On exit, the script removes the cluster, registry, networks and private keys. The printed private directory keeps `results.tsv`, the rendered policy, the public keys, the signed evidence and the logs.

If Kyverno does not become ready, review `logs/cluster.log` in that directory. A first run downloads the node and Kyverno images and can exceed the installation timeout on a slow connection.

## Release gates

Before authorising a publication, verify the branch and environment protections, the OIDC subject, the expected account and the [signing configuration](DEPENDENCIES.md#signing-and-admission). Require the following evidence from the release run.

| Boundary | Acceptance criterion |
| --- | --- |
| Source and quality | Both CI and the SonarQube quality gate succeed for the same commit. The [project measures](#sonarqube-quality-gate) are within their limits. The coverage report comes from the HTTP suite. |
| Container | The [container validation](#container-validation) passes in the build job. The C library of the final image passes its regression test. The SBOM contains components. |
| Transfer | The checksum manifest matches the build output. The run, attempt, local image ID and labels agree. |
| Publication | Only the protected publish job receives AWS credentials. The ECR manifest digest matches the push result. |
| Evidence | The image signature, CycloneDX attestation and release attestation, read from ECR, verify against the independently trusted public key. |
| Public output | The workflow logs and artefacts contain no account ID, role ID or key identifier. GitHub masks the account ID in the registry address. |

After a failure, resolve the cause and rerun the whole workflow. A new attempt must use its own build. If a base image has blocking findings, review a patched digest or a [package update](DEPENDENCIES.md#package-update) and repeat the scans.

For an OIDC rejection test, confirm that the environment blocks an unapproved branch. Independently verify that IAM rejects a non-matching subject without issuing credentials, and review the CloudTrail events. Never relax the trust policy or disclose a token to obtain a test result.

To check tag immutability in an isolated account, record an existing tag and its digest. ECR must reject a different image under that tag, and the original digest must remain unchanged. A push of identical bytes cannot establish immutability.

### SonarQube quality gate

The release attestation claims a passed quality gate, so the gate must measure the code. The [default gate](https://docs.sonarsource.com/sonarqube-cloud/standards/managing-quality-gates/introduction-to-quality-gates) checks only new code and passes the first analysis of a project without evaluating a condition. After the scan, `scripts/check-quality-gate.sh` therefore requires a passed gate and compares the measures of the whole project with these limits.

| Measure | Limit |
| --- | --- |
| Coverage | At least 80% |
| Security rating | A |
| Reliability rating | A |
| Security hotspots to review | None |

The script reads the results from the server and confirms that the newest analysis belongs to the commit of the release. A missing measure stops the release. The repository variable `MIN_COVERAGE` can raise the coverage limit, but the script refuses a value below 80. The [accepted risk of plain HTTP](ARCHITECTURE.md#plain-http-inside-the-cluster) is the only exception to the reported findings.

To confirm that a failed check stops a release, set `MIN_COVERAGE` above the current coverage and start a release. The build and publish jobs must not run. Delete the variable afterwards.

The limits work with every plan of SonarQube Cloud, including those without custom quality gates.

## Verify release evidence

Use the workspace that created the environment, the downloaded `release-evidence` artefact, [Cosign 3.1.7](DEPENDENCIES.md#signing-and-admission) and the KMS public key that the setup exported independently. Never verify a release with the `cosign.pub` file from the artefact, because its origin is the job under review. The [implementation guide](IMPLEMENTATION-GUIDE.md#step-8-verify-the-release) contains the commands for a successful verification and for the rejection of an altered SBOM.

The script verifies the signature and both attestations with the public key. It requires exactly one SBOM statement and one release statement for the digest. The signed SBOM must equal `sbom.cdx.json`. Every release claim must match the reports, including the SHA-256 values of the scan, SBOM, build metadata and advisory report. The script also rebuilds the checksum manifest and compares its hash with the signed value.

Compare the printed commit, run ID and attempt with the workflow run. The output files `*-verification.json` contain the registry address, so the workflow does not publish its own copies.

## Inspector and notifications

Allow Inspector to complete its scan after a push, then check the scan types, the coverage and the active findings of the reviewed release. `REPORTS` is the directory with the evidence of the release run.

```bash
(
  source scripts/common.sh; load_config; aws_guard
  digest="$(jq -er .digest "$REPORTS/release.json")"
  aws inspector2 batch-get-account-status --account-ids "$AWS_ACCOUNT_ID" |
    jq -r '.accounts[0].resourceState | to_entries[] | "\(.key) \(.value.status)"'
  aws inspector2 list-coverage --filter-criteria "$(jq -nc --arg id "arn:aws:ecr:$AWS_REGION:$AWS_ACCOUNT_ID:repository/$APP_REPO/$digest" \
    '{resourceId:[{comparison:"EQUALS",value:$id}]}')" | jq -r '.coveredResources[].scanStatus | "\(.statusCode) \(.reason)"'
  aws inspector2 list-findings --filter-criteria "$(jq -nc --arg d "$digest" \
    '{ecrImageHash:[{comparison:"EQUALS",value:$d}],findingStatus:[{comparison:"EQUALS",value:"ACTIVE"}]}')" |
    jq -r '.findings[] | "\(.severity) \(.title)"'
)
scripts/test-inspector-pattern.sh
CONFIRM_NEGATIVE_TEST=devsecops-eks scripts/test-inspector-alert.sh "$(jq -er .digest "$REPORTS/release.json")"
```

| Check | Acceptance criterion |
| --- | --- |
| Scan types | `ecr` is `ENABLED`. Every other type keeps its previous state. |
| Coverage | The release reports `ACTIVE SUCCESSFUL`. Without this result, an empty list of findings proves nothing. |
| Findings | No active HIGH or CRITICAL finding. Review all others before merging a promotion. |
| Event pattern | The rule matches a HIGH finding of the application repository. It ignores another repository, a MEDIUM finding and a closed finding. |
| Delivery | The test image produces at least one finding, and one email arrives for each. |

The delivery test creates genuine findings, so it covers Inspector, EventBridge, SNS and the subscription together. The test image contains only the name and version of an outdated package, and the script deletes it afterwards. Never deploy a vulnerable image to trigger an alert.

If an email is missing, compare the metrics `TriggeredRules` and `FailedInvocations` of the EventBridge rule with `NumberOfNotificationsDelivered` and `NumberOfNotificationsFailed` of the SNS topic in CloudWatch. They show which part failed.

### Scan period

Inspector repeats the scan of an image only for a limited time after its last push or its last use in a cluster. [The default period is seven days](https://docs.aws.amazon.com/inspector/latest/user/scanning-ecr.html) for accounts that activated ECR scanning on or after 15 October 2026. Afterwards, the coverage shows `SCAN_ELIGIBILITY_EXPIRED`, and the image causes no further alerts. Inspector determines the use on Amazon EKS itself and records it in the field `lastInUseAt` of the coverage. The first record can take up to 36 hours. Until it appears for the deployed release, only the date of the push counts.

If a release must remain covered for longer, extend the period. The setting applies to all repositories in the region, so agree on the change with the other projects in a shared account.

```bash
(
  source scripts/common.sh; load_config; aws_guard
  aws inspector2 get-configuration --query ecrConfiguration
  aws inspector2 update-configuration --ecr-configuration rescanDuration=LIFETIME
)
```

## Kubernetes context isolation

Every cluster script verifies its target before the first Kubernetes or Helm operation. The offline suite covers each rejection with simulated tools.

| Check | Requirement |
| --- | --- |
| Account | The AWS caller belongs to the account in `.env`. The scripts use only the configured profile and region, and refuse a protected region. |
| Cluster | The live ARN matches the configured account, region and name. The endpoint and creation time match `.state/cluster.json`, and the ownership tags match `.state/identity.json`. |
| Kubeconfig | `.state/kubeconfig` is a regular file owned by the operator. It contains one cluster, context and user, all named after the cluster ARN. |
| Connection | The API endpoint and certificate authority match the live cluster. A proxy, disabled TLS verification or any other connection setting causes rejection. |

The scripts pass the kubeconfig and context explicitly to `kubectl` and Helm. They also disable `kubectl` preferences and clear `HELM_KUBE*` variables, because either can select another API server despite an explicit context. Cluster creation disables the kubeconfig output of eksctl. The scripts export `KUBECONFIG` with the project path because `eksctl delete cluster` otherwise edits the default file.

If the kubeconfig is missing or does not match, first establish why. Then rebuild it from the verified cluster.

```bash
scripts/write-kubeconfig.sh
```

This command replaces only `.state/kubeconfig`. If the cluster itself does not match its receipt, the command stops without changing the file. Never edit the receipt. Loading the configuration with `scripts/common.sh` and `load_config` sets `KUBECONFIG` for that shell session, so use a separate session for other clusters.

## Admission

After the cluster setup, verify that both nodes are ready, the add-ons are healthy and both Kyverno policies report ready. Inspect the Kyverno service account, its IAM role annotation and the registry access.

```bash
scripts/kubectl.sh get nodes
scripts/kubectl.sh -n kyverno get deploy,pods,sa
```

Then run the [admission test](IMPLEMENTATION-GUIDE.md#step-12-test-the-admission-controls) with an independently verified release and at least one other digest without valid release evidence in the same repository. The script accepts further digests, such as an image signed with another key or an image with the copied evidence of a release. Never deploy such an image.

The dry runs must admit the signed image and reject the external reference, the tag-only reference and every other digest. Check that each denial names the expected admission policy. A schema, authorisation or connectivity failure is inconclusive.

The [local admission test](#local-admission-test) covers the remaining rejection and failure cases with the same policies. Require effective enforcement before the first promotion merge and before the connection of Argo CD.

## Rollout and rollback

After the merge of a [promotion](OPERATIONS.md#release-and-promote-a-change) or a [rollback](OPERATIONS.md#roll-back), run the deployment check against the exact release.

```bash
scripts/kubectl.sh -n argocd get application sample -o yaml
scripts/kubectl.sh -n devsecops get deploy,pod,svc,pdb
scripts/validate-deployment.sh "$(grep -o 'sha256:[0-9a-f]*' gitops/app/deployment.yaml)"
```

Require Argo CD to report `Synced` and `Healthy`, two ready replicas on the expected digest, a successful readiness probe and a service version matching the source commit. The output of the first command contains the registry address, so keep it private.

The `preStop` sleep keeps a terminating pod available for 5 seconds while the Service removes its endpoint. It requires Kubernetes 1.30 or later. The application then stops accepting connections and allows active requests up to 10 seconds to finish. Both must fit within the 30-second termination grace period. Investigate any container that exits with status 137.

To measure availability during a rollout, record the trusted GitOps commit and digest, and send continuous requests to the Service from an approved client in the cluster. Record errors, latency, readiness and replica counts. A local port forward follows one pod and cannot establish uninterrupted availability of the Service.

## Monitoring

Run the monitoring check after the first deployment. Require it to pass before relying on the dashboard.

```bash
scripts/validate-monitoring.sh
```

| Check | Acceptance criterion |
| --- | --- |
| Targets | Prometheus reaches exactly the running application pods. |
| Metrics | The request rate is above zero, and the available replicas equal the requested replicas. |
| Alert rules | `SampleUnavailable` and `SampleReplicasMissing` are healthy and inactive. |
| Access | Grafana rejects anonymous requests and the default password. |
| Dashboard | Grafana reaches Prometheus, and every panel query returns data. |

For an outage test, stop Kyverno and delete the application pods. The admission controls deny every replacement, so `SampleUnavailable` must fire. Then [recover the application](OPERATIONS.md#recover-after-a-kyverno-outage) and confirm that the alert clears. The [demonstration guide](DEMONSTRATION.md#outage-and-recovery) contains the commands.

## Cleanup

Follow the [cleanup guide](CLEANUP.md). Require an intact evidence export before the deletion of releases, approval for the exact plan, and a `PASS` result for every check of `scripts/verify-cleanup.sh`.
