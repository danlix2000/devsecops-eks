# Architecture and trust boundaries

This guide explains the design of the implementation, the boundaries between its components and its operating limits. All diagrams show implemented and validated functionality.

## Overview

A change passes the pipeline on GitHub, which publishes a signed image to Amazon ECR. A reviewed pull request selects the image for deployment. Argo CD applies this state to Amazon EKS, and Kyverno verifies the signed evidence before a pod starts.

![End-to-end DevSecOps architecture](diagrams/architecture.png)

| Boundary | Protection |
| --- | --- |
| Contributor to `main` | Pull request with passed checks, enforced for administrators |
| `main` to AWS | Temporary credentials for one job in one protected environment |
| Build job to publish job | Hashes of the archive and every report, transferred separately from the files |
| Registry to cluster | Signature and attestations, verified with a public key that the operator exported |
| Git to cluster | Argo CD reads one directory of one repository. GitHub has no access to the cluster. |
| Operator to cluster | API endpoint restricted to one address, separate kubeconfig, verified identity |

## GitOps repository decision

> [!IMPORTANT]
> Separate repositories for the application source and the GitOps state are generally recommended for production environments. They support independent access controls, deployment approvals and separation of responsibilities. This implementation deliberately uses a single repository to demonstrate and validate the complete end-to-end DevSecOps workflow.

| Aspect | Single repository in this implementation | Separate GitOps repository |
| --- | --- | --- |
| Access control | Whoever can merge into `main` can change the source and the deployment state. | Each repository has its own roles. |
| Approval | One set of branch protection rules covers code and deployments. | A deployment can require other reviewers than a code change. |
| History | Promotions and code changes share one history. The release workflow ignores changes that affect only `gitops/`. | The history of the GitOps repository contains only promotions and rollbacks. |
| Compromised `main` branch | An attacker controls the source and the deployment state. Kyverno still admits only releases that the pipeline has signed. | The deployment state stays outside the reach of the source repository, so a new release still needs an approval there. |

The scripts enforce the single repository. To separate the deployment state, move `gitops/app` to its own repository, adapt the repository and ancestry checks in [bootstrap-gitops.sh](../scripts/bootstrap-gitops.sh) and [gitops.sh](../scripts/gitops.sh), protect the new repository, and grant the promotion job access to that repository only. The signing and admission controls do not depend on the repository structure.

## Pull request validation and release publication

Two workflows have different triggers, permissions and results.

![Pull request validation and release workflow](diagrams/ci-pipeline.png)

| | Pull request validation | Release publication |
| --- | --- | --- |
| Workflow | [ci.yml](../.github/workflows/ci.yml) | [release.yml](../.github/workflows/release.yml), which repeats the checks of `ci.yml` |
| Trigger | Every pull request | A merge into `main` that changes more than `docs/` or `gitops/`, or a manual start |
| Permissions | Read-only GitHub token without secrets | One job in the environment `release` can request an identity token for AWS. |
| Result | Required status for the branch protection | Signed image with verified evidence |

The build removes [unused components](DEPENDENCIES.md#runtime-image) from the pinned Python image and copies the result into new layers. It checks the base layers, image contents, application process, runtime restrictions, HTTP endpoints and response to SIGTERM before it exports one image archive. Trivy reads the archive through a read-only mount without access to the Docker socket. The build checks the archive hash after each scan. A separate [advisory check](DEPENDENCIES.md#advisory-coverage) covers unfixed Alpine vulnerabilities and the interpreter.

The [artefact verifier](../scripts/verify-build.sh) runs before the build emits its manifest digest and again before the publishing script loads the image. The publish job receives the expected digest through a separate job output. The verifier checks the five file hashes, commit, run, attempt and pinned references. It links the Docker image ID to the [OCI configuration](https://github.com/opencontainers/image-spec/blob/main/config.md#imageid) through the archive, resolving a manifest or index when necessary. Trivy's vulnerability report and CycloneDX inventory must identify that same configuration. The advisory report must match the image ID, interpreter version and scanned packages.

The publishing script checks the loaded image ID and labels before publication, then compares the ECR digest with the push result. These checks detect accidental changes and mismatched artefacts. A compromised build could still produce consistent but false evidence.

## Identity and signing key

GitHub stores no AWS access key. The publish job requests a signed OpenID Connect (OIDC) token from GitHub. AWS STS compares the token with the trust policy of the publishing role and returns temporary credentials for this role only.

![GitHub OIDC, AWS STS, IAM, AWS KMS and Amazon ECR](diagrams/identity-and-signing.png)

The [trust policy](AWS-PERMISSIONS.md#publishing-role) requires the exact environment subject, the `main` branch and the numeric repository and owner IDs. The publishing role has no EKS permissions. The [key policy](AWS-PERMISSIONS.md#signing-key) allows only this role to sign.

## Image identity and signed evidence

![Container supply chain security](diagrams/supply-chain.png)

| Evidence | What it establishes |
| --- | --- |
| Image digest | The SHA-256 digest identifies the registry manifest and indirectly its configuration and layers. The local image ID, source commit and tag identify different objects. |
| Image signature | Cosign uses the non-exportable KMS private key to sign a payload referencing the digest. Verification requires the trusted public key and the same digest. |
| Software bill of materials (SBOM) | The CycloneDX document lists components, versions and relationships. The vulnerability report records the separate scan findings. |
| Attestations | Two signed in-toto statements bind the digest to the SBOM and to the release claims. These include the commit, run, attempt, gate results and hashes of the archive, scan, SBOM, build metadata, advisory report and checksum manifest. |

ECR prevents overwriting application tags. GitOps identifies the deployed image by digest and [omits the registry address](#private-registry-address). Cosign stores each signature and attestation as a [Sigstore bundle](https://docs.sigstore.dev/about/bundle/) in the same repository. Each bundle is an untagged OCI referrer of the image digest, so immutable tags do not prevent its storage. A principal that can delete evidence can block admission, but cannot create evidence that verifies without the signing key. The publishing role has no permission to delete.

The [ECR lifecycle policy](../platform/ecr-lifecycle.json) of the application repository expires only unsigned admission test images, seven days after the push. ECR cannot determine which releases are deployed or needed for a rollback, so releases never expire automatically. The lifecycle policy also [removes the evidence of a deleted image](https://docs.aws.amazon.com/AmazonECR/latest/userguide/LifecyclePolicies.html) within 24 hours. Never add a rule for untagged images, because every item of evidence is untagged.

The [signing script](../scripts/sign-release.sh) accepts any Cosign key reference. The release workflow passes the KMS key, and the local admission test passes a temporary key file. The [verification script](../scripts/verify-release.sh) needs only the public key. It checks the signature and both attestations, then compares every signed claim with the reports. The publish job runs both scripts, and an operator can [repeat the verification](TEST-PLAN.md#verify-release-evidence) with an independently exported key.

The pipeline creates no public transparency log entries, so the verification provides no Rekor inclusion proof or trusted timestamp. See [signing and admission requirements](DEPENDENCIES.md#signing-and-admission).

## GitOps and admission

Synchronisation and admission are independent controls. Argo CD decides which state it applies, and Kyverno decides which images may run.

![Argo CD synchronisation and Kyverno admission control](diagrams/gitops-admission.png)

The directory [gitops/app](../gitops/app) on `main` holds the approved deployment state. Argo CD reads it every minute, applies it and corrects manual changes.

### Admission controls

The [policy renderer](../scripts/render-policy.py) produces three controls for pods and ephemeral containers in the `devsecops` namespace. Kyverno applies its two policies to workload controllers such as Deployments as well.

| Control | Requirement |
| --- | --- |
| `devsecops-approved-images` (Kyverno `ValidatingPolicy`) | Every container image is a digest from the application repository. Tags, other repositories and image volumes are denied. |
| `devsecops-release-evidence` (Kyverno `ImageValidatingPolicy`) | The trusted key signed the image digest, a CycloneDX SBOM for the same image configuration and exactly one version of the release claims. The claims name the digest and report `PASS` for every gate. |
| `devsecops-require-kyverno` (Kubernetes `ValidatingAdmissionPolicy`) | The Kyverno webhook configuration exists and enforces both policies. |

All three controls use `failurePolicy: Fail`. If Kyverno or the registry is unavailable, the API server denies new pods. Running pods continue.

Kyverno deletes its webhook configuration when its admission controller is scaled to zero or uninstalled. Without the third control, the API server would then admit any image. The API server evaluates that control itself, so it does not depend on Kyverno.

Kyverno accepts any trusted bundle as an image signature, including an attestation. The policy therefore also requires the [signature predicate type](https://github.com/sigstore/cosign/blob/main/specs/BUNDLE_SPEC.md). The image verification cache is disabled in the [Kyverno settings](../platform/kyverno-values.yaml), so removing evidence blocks the next admission.

These controls do not restrict users who can change policies, webhook configurations or namespace labels. Limit those permissions to the cluster operator.

### Promotion and rollback

![Release promotion and rollback](diagrams/promotion-and-rollback.png)

Both operations are pull requests that change only the image digest and the source commit. A [promotion](OPERATIONS.md#release-and-promote-a-change) selects a new verified release. A [rollback](OPERATIONS.md#roll-back) restores the manifest of an earlier commit whose release still exists in the registry. Kubernetes replaces the pods one at a time in both cases, and Kyverno verifies the evidence of every new pod.

### Private registry address

The address of a private ECR registry contains the AWS account ID, so a complete image reference must not appear in a public repository. The manifest names the image `registry.invalid/devsecops` and selects the release by digest. The [bootstrap script](../scripts/bootstrap-gitops.sh) reads the account and region from the private `.env` file and adds a [Kustomize image override](https://argo-cd.readthedocs.io/en/stable/user-guide/kustomize/) to the Argo CD Application. Only the cluster stores this Application.

The override replaces the name and keeps the digest, so a reviewed commit alone decides which release runs. The top-level domain `.invalid` is [reserved](https://www.rfc-editor.org/rfc/rfc6761#section-6.4) and never resolves. Without the override, Kyverno rejects the pods, and no registry could supply a substitute image.

## Vulnerability monitoring

The release gates judge an image once, before its publication. Amazon Inspector judges the stored image again when new vulnerability data arrives.

![Amazon Inspector, EventBridge and SNS](diagrams/vulnerability-alerts.png)

| | Pre-release gates | Post-publication monitoring |
| --- | --- | --- |
| Tools | Trivy and the advisory check | Amazon Inspector |
| Time | During the build, before the push | After every push and whenever vulnerability data changes |
| Result | A HIGH or CRITICAL finding stops the release. | A HIGH or CRITICAL finding sends an email. |
| Effect on the cluster | An affected image is never published. | None. The release continues to run until an operator [replaces it](OPERATIONS.md#respond-to-a-vulnerability-alert). |

Inspector creates one event for each finding. An EventBridge rule forwards only active HIGH and CRITICAL findings of the application repository to an SNS topic. Lower severities stay visible in Inspector. Reviewers must also check the scan completion and the findings before they merge a promotion, even when no alert arrives.

Inspector [stops scanning an image](TEST-PLAN.md#scan-period) that was neither pushed nor used for a period that the account defines. It does not scan the signature and attestations, because they are not images.

## EKS control plane and workloads

The cluster uses a private API endpoint and a public endpoint restricted to the administrator's address. The operator scripts connect through a [project-specific kubeconfig and context](TEST-PLAN.md#kubernetes-context-isolation). Two workers use public subnets for outbound traffic. SSH is disabled. The application runs as a non-root user with a read-only root file system. On termination, it finishes active requests within the pod grace period. A ClusterIP Service routes traffic to ready pods.

The operator manages the namespaces, add-ons and admission policies separately from GitOps. The node role pulls application images. The add-ons have only the permissions that they need:

| Component | Permissions | Availability |
| --- | --- | --- |
| Kyverno admission controller | A read-only ECR role through IAM roles for service accounts (IRSA). The other Kyverno controllers are disabled. | Two replicas with a disruption budget. Admission continues while one replica restarts. |
| Argo CD | Roles in the `argocd` and `devsecops` namespaces, without a cluster role. It can change only Deployments, Services and disruption budgets. Its project accepts only the configured repository, namespace and resource types. | One replica of each component. Running pods do not depend on it. |
| Prometheus and kube-state-metrics | Read access to pods and Deployments in the `devsecops` namespace | One replica with temporary storage |
| Grafana | No access to the Kubernetes API | One replica with a provisioned dashboard |

### Monitoring

![Prometheus and Grafana monitoring](diagrams/monitoring.png)

Prometheus scrapes both application pods and reads the state of the Deployment from kube-state-metrics. Two rules detect an unavailable service and missing replicas. Grafana shows the request rates, replicas, alerts and the running image digests. Neither has a public address, and alerts stay inside the cluster.

## Plain HTTP inside the cluster

The service uses plain HTTP, and the runtime image contains no TLS library. SonarQube reports this as rule [S5332](https://rules.sonarsource.com/python/RSPEC-5332/). The project accepts the risk for this internal service under these conditions:

- The only Service has the type `ClusterIP`. The manifests define no Ingress, gateway, load balancer, node port or host network.
- The service reads only the request path. Its responses contain the health status, the service name, the source commit and a request counter. It uses no credentials, cookies or personal data.
- The exception in [app/server.py](../app/server.py) covers one line and one rule. Every other finding still counts towards the [quality gate](TEST-PLAN.md#sonarqube-quality-gate). The offline tests reject a wider exception and a public Service.

An attacker with access to the cluster network can still read or change the responses.

**A production deployment must use TLS.** The same applies to any deployment that is reachable from outside the cluster or handles sensitive data. Terminate TLS at the load balancer or ingress, encrypt the connection to the pods, for example with a service mesh, and remove the exception.

## Operating limits

The implementation validates a workflow and does not provide the isolation, capacity or availability of a production platform. Review the following limits before you reuse parts of it.

| Area | Limit |
| --- | --- |
| Approval | With a single maintainer, no second person approves a change or a release. |
| Repository structure | The application source and the deployment state [share one repository](#gitops-repository-decision). |
| Worker capacity | A `t3a.medium` worker runs at most 17 pods, which equals the number that all components need on one worker. While the other worker is unavailable, a rolling update or an additional pod has no room. In a drain test with one additional pod, the second application replica stayed pending until the worker returned. The remaining replica answered every request. |
| Loss of a worker | Only a planned drain was tested. An abrupt loss was not. |
| Kyverno outage | New application pods are denied while Kyverno is unavailable. Running pods continue. Afterwards, the denied pods can need a [restart of the Deployment](OPERATIONS.md#recover-after-a-kyverno-outage). |
| Failure cases | An unavailable registry, an unreachable webhook and withdrawn evidence are covered by the [local admission test](TEST-PLAN.md#local-admission-test), not by a test on EKS. |
| Monitoring | Prometheus uses temporary storage, and no alert leaves the cluster because Alertmanager is not installed. |
| Network | Workers use public subnets, and the application uses [plain HTTP](#plain-http-inside-the-cluster) inside the cluster. |
| Retention | The checks do not cover how long ECR retains signed evidence. |

The [validation guide](TEST-PLAN.md#validation-coverage) distinguishes simulated, local and live results.

## Diagram symbols

| Symbols | Source |
| --- | --- |
| AWS services | [AWS Architecture Icons](https://aws.amazon.com/architecture/icons/) |
| Argo CD, Kubernetes, Kyverno and Prometheus | [CNCF artwork](https://github.com/cncf/artwork) |
| Cosign | [Sigstore community artwork](https://github.com/sigstore/community) |
| Semgrep | [Semgrep repository](https://github.com/semgrep/semgrep) |
| Docker, GitHub, GitHub Actions, Grafana, Python, SonarQube Cloud and Trivy | [Simple Icons](https://simpleicons.org/) |

The diagrams were created with [draw.io](https://www.drawio.com/). The logos are trademarks of their owners. Their use identifies the products and does not imply an endorsement.
