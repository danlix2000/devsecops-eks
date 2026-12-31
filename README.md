<p align="center">
  <img src="docs/images/technologies.png" alt="Amazon EKS, GitHub Actions, SonarQube, Semgrep, Trivy, Docker, Cosign, AWS KMS, Argo CD, Kyverno, Prometheus and Grafana">
</p>

<h1 align="center">End-to-End DevSecOps Pipeline on AWS EKS</h1>

<p align="center">
  <a href="https://docs.aws.amazon.com/eks/"><img src="https://img.shields.io/badge/Amazon%20EKS-1.37-FF9900" alt="Amazon EKS 1.37"></a>
  <a href="https://argo-cd.readthedocs.io/"><img src="https://img.shields.io/badge/Argo%20CD-3.6.7-EF7B4D" alt="Argo CD 3.6.7"></a>
  <a href="https://kyverno.io/"><img src="https://img.shields.io/badge/Kyverno-1.20.0-2B6CB0" alt="Kyverno 1.20.0"></a>
  <a href="https://docs.sigstore.dev/cosign/"><img src="https://img.shields.io/badge/Cosign-3.1.7-4C8BB8" alt="Cosign 3.1.7"></a>
  <a href="https://cyclonedx.org/"><img src="https://img.shields.io/badge/SBOM-CycloneDX%201.7-2E7D32" alt="CycloneDX 1.7 SBOM"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/Licence-MIT-blue" alt="Licence: MIT"></a>
</p>

**A reference implementation of a secure delivery pipeline, from the pull request to a monitored workload on Amazon EKS.** Every release passes automated security gates and receives a signature, a software bill of materials (SBOM) and a signed record of its gate results. The cluster admits an application image only after it has verified all three. The workload is a small Python service, so the delivery controls remain the focus.

## Contents

- [Objectives](#objectives)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Pipeline](#pipeline)
- [Validated outcomes](#validated-outcomes)
- [Getting started](#getting-started)
- [Repository structure](#repository-structure)
- [Documentation](#documentation)
- [Cleanup](#cleanup)
- [Limitations](#limitations)
- [Licence](#licence)

## Objectives

- **Reject unsafe changes early.** Code, dependency, configuration and secret scans protect the `main` branch.
- **Publish without stored cloud credentials.** One protected job receives temporary AWS credentials.
- **Make every release verifiable.** Signed evidence connects the image to its source commit, components and gate results.
- **Deploy only approved and verified images.** Git records the approved state, and the cluster verifies the evidence independently.
- **Detect new risks after the release.** Continuous image scans and monitoring report vulnerabilities and outages.

## Architecture

![End-to-end DevSecOps architecture](docs/diagrams/architecture.png)

The [architecture guide](docs/ARCHITECTURE.md) explains the components, trust boundaries and operating limits.

> [!IMPORTANT]
> Separate repositories for the application source and the GitOps state are generally recommended for production environments. They support independent access controls, deployment approvals and separation of responsibilities. This implementation deliberately uses a single repository to demonstrate and validate the complete end-to-end DevSecOps workflow. The [GitOps repository decision](docs/ARCHITECTURE.md#gitops-repository-decision) compares both structures.

## Technology stack

| Responsibility | Technologies |
| --- | --- |
| Source control and automation | GitHub, GitHub Actions |
| Quality and security analysis | SonarQube Cloud, Semgrep, Gitleaks, Trivy |
| Container image and SBOM | Docker, Trivy, CycloneDX |
| Identity and signing | GitHub OIDC, AWS STS, AWS IAM, AWS KMS, Cosign |
| Image registry | Amazon ECR |
| Cluster provisioning | eksctl, Helm, Bash |
| Continuous delivery and admission | Argo CD, Kustomize, Kyverno |
| Vulnerability alerts | Amazon Inspector, Amazon EventBridge, Amazon SNS |
| Monitoring | Prometheus, kube-state-metrics, Grafana |

## Pipeline

The stages run in this order. A failed check stops the release at its stage.

### 1. Pull request validation

Every pull request runs all source checks with a read-only token and without secrets. Branch protection requires their success, also from administrators. A merge into `main` starts the separate release workflow.

![Pull request validation and release workflow](docs/diagrams/ci-pipeline.png)

### 2. Release build and image scan

- **Quality gate.** SonarQube Cloud must report at least 80% coverage, security and reliability ratings of A and no open security hotspot.
- **Container image.** The build uses only pinned inputs. The runtime image contains no shell or package manager and runs as a non-root user.
- **Image scan.** Trivy stops the release on every HIGH or CRITICAL vulnerability, including unfixed ones. A second check covers Alpine and CPython advisories.
- **SBOM.** Trivy exports the CycloneDX SBOM from the same archive that it has scanned.

### 3. Publication and signature

- **Temporary credentials.** The publish job exchanges a GitHub OIDC token for a short AWS session. The trust policy accepts only this repository, the `main` branch and the protected `release` environment. The [identity diagram](docs/ARCHITECTURE.md#identity-and-signing-key) shows the exchange.
- **Registry.** Amazon ECR stores the image under an immutable tag.
- **Signature and attestations.** Cosign signs the image digest, the SBOM and the release claims. The private key never leaves AWS KMS.
- **Verification.** The job reads the evidence back from ECR and verifies it before it reports the release.

![Container supply chain security](docs/diagrams/supply-chain.png)

### 4. GitOps deployment and admission control

- **Argo CD** applies the approved digest from [gitops/app](gitops/app) and corrects manual changes. GitHub has no access to the cluster.
- **Kyverno** verifies the signature, the SBOM and the release claims for every new pod.
- **Failure behaviour.** The cluster denies new pods while Kyverno or the registry is unavailable. Running pods continue.

![GitOps synchronisation and admission control](docs/diagrams/gitops-admission.png)

### 5. Promotion and rollback

A promotion selects a new release, and a rollback restores an earlier one. Both are pull requests that change only the image digest and the source commit.

![Release promotion and rollback](docs/diagrams/promotion-and-rollback.png)

### 6. Vulnerability alerts

The release gates check an image once. Amazon Inspector scans the stored image again when new vulnerability data arrives. EventBridge and SNS report HIGH and CRITICAL findings by email.

![Release gates and continuous vulnerability monitoring](docs/diagrams/vulnerability-alerts.png)

### 7. Monitoring

Prometheus collects the state and the requests of the application, and two alert rules detect an unavailable service and missing replicas. This Grafana dashboard was recorded during a rolling update. The running digest changes while two replicas remain available.

![Grafana dashboard during a rolling update](docs/images/grafana-dashboard.png)

## Validated outcomes

These results come from live runs on GitHub, SonarQube Cloud and AWS. The reference environment has since been removed.

| Area | Result |
| --- | --- |
| Security gates | GitHub blocked the merge of a pull request with unsafe code. A release below a raised coverage limit stopped before its build. |
| Code quality | SonarQube Cloud measured 93.8% coverage, ratings of A and no open issue. |
| New vulnerability | The advisory check stopped a release because of CVE-2026-162324 in the C library until the package was updated. |
| AWS identity | AWS issued temporary credentials to the publish job and refused a token from another branch. |
| Signed releases | Four releases were verified from ECR. An altered SBOM and a second image under an existing tag were rejected. |
| Admission control | EKS admitted the signed releases. It denied unsigned, untrusted and incompletely attested images, mutable tags and external images. |
| Delivery | Two promotions and one rollback served 40,669 test requests without an error. Argo CD reverted a manual change. |
| Vulnerability alerts | An outdated test image caused 48 findings, and each finding caused exactly one notification. |
| Monitoring | The availability alert fired during a controlled outage and cleared after the recovery. |

They describe the tested conditions and guarantee no behaviour under other loads or failures. The [validation guide](docs/TEST-PLAN.md#validation-coverage) separates simulated, local and live results and lists the scenarios that remain untested.

## Getting started

The local checks need no cloud account. Use Linux x86-64 with Bash, Git, GNU Make, jq and CPython 3.12 or 3.13.

```bash
git clone https://github.com/danlix2000/devsecops-eks.git
cd devsecops-eks
python3 -m venv "$HOME/.venvs/devsecops-eks"
source "$HOME/.venvs/devsecops-eks/bin/activate"
python3 -I -m pip --isolated --require-virtualenv install \
  --require-hashes --only-binary=:all: -r requirements-dev.txt
make test
```

The [implementation guide](docs/IMPLEMENTATION-GUIDE.md) creates the complete environment step by step. It needs a non-production AWS account, a GitHub repository and a SonarQube Cloud organisation.

## Repository structure

```text
.
├── .github/workflows/    Pull request validation and release workflow
├── app/                  HTTP service
├── docs/                 Guides, diagrams and screenshots
├── gitops/app/           Approved deployment state, applied by Argo CD
├── platform/             Scanner rules, alert pattern and add-on settings
├── scripts/              Setup, checks, release, validation and cleanup
├── tests/                Regression tests with simulated services
├── config.env.example    Template for the private settings
├── Dockerfile            Build of the runtime image
├── Makefile              Test targets
└── tool-images.env       Pinned base, scanner and test images
```

The scripts read their settings from the private file `.env` and record every AWS resource that they create in `.state`. Git ignores both. Each operation verifies the AWS account and the cluster first and never uses the default kubeconfig.

## Documentation

| Guide | Content |
| --- | --- |
| [Implementation](docs/IMPLEMENTATION-GUIDE.md) | Complete setup, from the workstation to the monitored deployment |
| [Operations](docs/OPERATIONS.md) | Release, promotion, rollback, alerts and troubleshooting |
| [Cleanup](docs/CLEANUP.md) | Evidence export, deletion, verification and redeployment |
| [Architecture](docs/ARCHITECTURE.md) | Design decisions, trust boundaries and operating limits |
| [Validation](docs/TEST-PLAN.md) | Checks, acceptance criteria and validation coverage |
| [Demonstration](docs/DEMONSTRATION.md) | Guided presentation of the running environment |
| [AWS permissions](docs/AWS-PERMISSIONS.md) | Roles, key policy and rules for shared accounts |
| [Dependencies](docs/DEPENDENCIES.md) | Pinned versions, updates and vulnerability handling |
| [References](docs/SOURCES.md) | Vendor documentation for each component |

## Cleanup

The cleanup scripts delete only resources that the project created and tagged. List the planned deletions first. This command changes nothing.

```bash
scripts/cleanup.sh --scope full --preview
```

The [cleanup guide](docs/CLEANUP.md) then covers the export of the signed evidence, the deletion and the final verification.

## Limitations

- The [operating limits](docs/ARCHITECTURE.md#operating-limits) describe the capacity, recovery and monitoring of this implementation. Review them before you reuse parts of it.
- With a single maintainer, no second person approves a change or a release.
- The service uses [plain HTTP inside the cluster](docs/ARCHITECTURE.md#plain-http-inside-the-cluster). A production deployment must use TLS.
- The container image supports only x86-64.

## Licence

Released under the [MIT License](LICENSE). The product logos belong to their owners. The architecture guide lists [their sources](docs/ARCHITECTURE.md#diagram-symbols).
