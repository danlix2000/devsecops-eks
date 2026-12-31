# Implementation guide

This guide builds the complete pipeline from a fresh clone to a monitored application on Amazon EKS. Follow the steps in order, because most scripts check the results of earlier steps.

![End-to-end DevSecOps architecture](diagrams/architecture.png)

| Stage | Steps | Result |
| --- | --- | --- |
| Local | [1. Prepare the workstation](#step-1-prepare-the-workstation) | Tools, Python environment and passed local checks |
| Accounts | [2. Configure AWS access](#step-2-configure-aws-access), [3. Create the GitHub repository](#step-3-create-the-github-repository), [4. Configure SonarQube Cloud](#step-4-configure-sonarqube-cloud) | Private configuration, protected `main` branch and `release` environment, analysis project |
| Release | [5. Create the registry, signing key and publishing role](#step-5-create-the-registry-signing-key-and-publishing-role), [6. Validate the security gates](#step-6-validate-the-security-gates), [7. Publish a signed release](#step-7-publish-a-signed-release), [8. Verify the release](#step-8-verify-the-release), [9. Enable the vulnerability alerts](#step-9-enable-the-vulnerability-alerts) | Signed image with a verified SBOM and attestations in Amazon ECR, continuous scanning |
| Cluster | [10. Create the EKS cluster](#step-10-create-the-eks-cluster), [11. Install the cluster add-ons](#step-11-install-the-cluster-add-ons), [12. Test the admission controls](#step-12-test-the-admission-controls) | Cluster that admits only verified releases |
| Application | [13. Deploy through GitOps](#step-13-deploy-through-gitops), [14. Check the monitoring](#step-14-check-the-monitoring) | Running and monitored application |

Continue with the [operations guide](OPERATIONS.md) for new releases, rollbacks and troubleshooting, and with the [cleanup guide](CLEANUP.md) to remove the environment.

## Repository structure decision

Separate repositories for the application source and the GitOps state are generally recommended for production environments. They support independent access controls, deployment approvals and separation of responsibilities. This implementation deliberately uses a single repository to demonstrate and validate the complete end-to-end DevSecOps workflow. The [architecture guide](ARCHITECTURE.md#gitops-repository-decision) explains the consequences and the changes for a separate repository.

## Conventions

- Run the commands in Bash from the repository root. In every new terminal, activate the Python environment from step 1 and set the variables of earlier steps again, such as `REPORTS` from step 7.
- Replace the example values `your-account/devsecops-eks` and `111122223333` with your own.
- Some blocks stand in parentheses. They load `scripts/common.sh`, whose strict error handling would otherwise close the terminal after an error.
- Steps 3 to 14 change GitHub, SonarQube Cloud or AWS. The scripts stop until you confirm the target in a variable such as `CONFIRM_ACCOUNT`.

## Step 1: Prepare the workstation

Use Linux x86-64 with glibc, Bash, Git, GNU Make, GNU core utilities, curl, jq and OpenSSL. Install the following tools from their publishers. The table lists the tested versions.

| Tool | Version | Used from |
| --- | --- | --- |
| [CPython](https://www.python.org/downloads/) with `venv` | 3.12 or 3.13 (CI uses 3.13.18) | Step 1 |
| [Docker Engine](https://docs.docker.com/engine/install/) with Buildx | 29.10 | Step 1 |
| [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) | 2.34 | Step 2 |
| [GitHub CLI](https://cli.github.com/) | 2.108 | Step 3 |
| [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/) | 3.1.7 | Step 8 |
| [eksctl](https://docs.aws.amazon.com/eks/latest/eksctl/installation.html) | 0.234 | Step 10 |
| [kubectl](https://kubernetes.io/docs/tasks/tools/) | 1.37, at most one minor version away from the cluster | Step 10 |
| [Helm](https://helm.sh/docs/intro/install/) | 4.3 | Step 11 |
| [Kind](https://kind.sigs.k8s.io/) | 0.33.0 | [Local admission test](TEST-PLAN.md#local-admission-test) |

Cosign checks the release evidence, so confirm the hash of its binary during the installation.

```bash
(
  set -e
  directory="$(mktemp -d)"
  trap 'rm -rf "$directory"' EXIT
  cd "$directory"
  url=https://github.com/sigstore/cosign/releases/download/v3.1.7
  curl -fsSLO "$url/cosign-linux-amd64"
  curl -fsSLO "$url/cosign_checksums.txt"
  sha256sum --check --ignore-missing cosign_checksums.txt
  install -D -m 0755 cosign-linux-amd64 "$HOME/.local/bin/cosign"
)
cosign version
```

Clone the repository and create a Python virtual environment outside the checkout. The installer accepts only the wheels with the hashes in [requirements-dev.txt](../requirements-dev.txt).

```bash
git clone https://github.com/danlix2000/devsecops-eks.git
cd devsecops-eks
python3 -m venv "$HOME/.venvs/devsecops-eks"
source "$HOME/.venvs/devsecops-eks/bin/activate"
python3 -I scripts/python_locks.py
python3 -I -m pip --isolated --require-virtualenv install --require-hashes --only-binary=:all: -r requirements-dev.txt
python3 -I scripts/python_locks.py --check-installed
scripts/assert-locks.sh
make test
```

**Expected result.** The last line of the test output is `OK`. The tests simulate AWS, GitHub and Kubernetes, so they need no accounts. `make test-offline` omits the tests that open a local port.

Then run the scanners. They need Docker, access to the image registries and the full Git history.

```bash
scripts/refresh-trivy-db.sh
scripts/test-security-gates.sh
scripts/source-checks.sh
```

**Expected result.** The second script prints eight lines with `PASS`. It confirms that each scanner accepts clean input and rejects unsafe input. The [host validation](TEST-PLAN.md#host-validation) runs all local checks together, including the container build.

## Step 2: Configure AWS access

The operator creates the AWS resources with short-lived credentials. The scripts use only the profile and region in the private `.env` file and ignore AWS credentials and profiles from the shell.

Use a non-production account, preferably one without other projects. Set up a profile with [AWS IAM Identity Center](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html) and log in.

```bash
aws configure sso --profile devsecops
aws sso login --profile devsecops
aws sts get-caller-identity --profile devsecops --region us-east-1
```

An administrator session is sufficient in a dedicated account. In an account with other projects, grant only the actions in the [operator table](AWS-PERMISSIONS.md#operator) and read the [shared account rules](AWS-PERMISSIONS.md#shared-accounts).

Create the private configuration file. Git ignores it.

```bash
cp -n config.env.example .env
chmod 600 .env
```

Edit `.env`. The comments in [config.env.example](../config.env.example) describe each setting.

```bash
AWS_ACCOUNT_ID=111122223333
AWS_PROFILE=devsecops
AWS_REGION=us-east-1
PROTECTED_REGIONS="eu-west-1 eu-central-1"
ACCOUNT_USE=dedicated
PROJECT_NAME=devsecops-eks
GITHUB_REPOSITORY=your-account/devsecops-eks
OIDC_SUBJECT_MODE=immutable
```

| Setting | Meaning |
| --- | --- |
| `PROTECTED_REGIONS` | Regions of other environments. The scripts refuse to work there. |
| `ACCOUNT_USE` | `dedicated`, or `shared` if other projects use the account. The scripts then protect its GitHub OIDC provider and scanning rules. |
| `PROJECT_NAME` | The prefix of every resource name and the value of the `Project` tag |
| `OIDC_SUBJECT_MODE` | Repositories created after 15 July 2026 use `immutable` [subjects](https://docs.github.com/en/actions/reference/security/oidc) with the numeric IDs of the owner and repository. Select `legacy` for the older format. |

**Verify.** The following command changes nothing. Compare the account, region and profile with the intended target, and select a Kubernetes version from its table for step 10.

```bash
scripts/show-account.sh
```

## Step 3: Create the GitHub repository

GitHub stores the source and the approved deployment state, runs the pipeline and proves the identity of the publish job to AWS.

Every commit in a public repository shows an email address. To keep yours private, select **Keep my email addresses private** in the [email settings](https://docs.github.com/en/account-and-profile/how-tos/email-preferences/setting-your-commit-email-address) of GitHub and configure the noreply address shown there with `git config user.email`.

```bash
gh auth login --scopes workflow
git remote remove origin
gh repo create your-account/devsecops-eks --public --source . --remote origin --push
```

The first command requests permission to change workflow files. The second removes the remote of the clone, because the GitHub CLI could otherwise select that repository instead of yours. The push publishes no release, because the variable `RELEASE_ENABLED` does not exist yet.

Protect the repository. `REVIEWS` is the number of required approvals. Authors cannot approve their own pull requests, so a project with a single maintainer needs `0`.

```bash
export CONFIRM_REPOSITORY=your-account/devsecops-eks
REVIEWS=0 scripts/github-repository.sh
```

| Control | Effect |
| --- | --- |
| Branch protection for `main` | Every change needs a pull request with a passed `checks` job, including changes by administrators. Force pushes and deletion are blocked. |
| Environment `release` | Only `main` can use it. AWS trusts only jobs in this environment. |
| Workflow permissions | Jobs receive a read-only GitHub token unless they request more. |
| Secret scanning and push protection | GitHub rejects a push that contains a known token format. |

With a second maintainer, require independent approval. The person who starts a release then cannot approve it.

```bash
REVIEWS=1 REVIEWER_ID="$(gh api users/second-maintainer --jq .id)" scripts/github-repository.sh
```

Without a second person, the automated gates still apply, but anyone who controls the maintainer's GitHub account can change `main` and publish a release.

A public repository supports all of these controls. For private repositories, check which [GitHub plan](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments) provides branch protection, environments and required reviewers.

**Verify.** The script ends with `GitHub protects main and the release environment.` The next command prints the identity that AWS will require in step 5: the subject `repo:<owner>@<owner ID>/<repository>@<repository ID>:environment:release`, the reference `refs/heads/main` and both numeric IDs.

```bash
scripts/github-claims.sh
```

## Step 4: Configure SonarQube Cloud

SonarQube Cloud analyses the code quality, security and test coverage. The release continues only if the quality gate and the [project limits](TEST-PLAN.md#sonarqube-quality-gate) pass.

Complete the first two steps in the browser, because SonarQube Cloud offers no API for them.

1. Sign in at [sonarcloud.io](https://sonarcloud.io), or at [sonarqube.us](https://docs.sonarsource.com/sonarqube-cloud/getting-started/getting-started-in-us-region) for the US region, with the GitHub account. Import the GitHub account as an organisation and limit the GitHub app to this repository. Do not import the project, because this starts an automatic analysis that competes with the analysis in the pipeline.
2. Generate a personal access token with an expiry date in the account settings. Releases fail after it expires.

Add the server and the organisation key to `.env`.

```bash
SONAR_HOST_URL=https://sonarcloud.io
SONAR_ORGANIZATION=your-organisation-key
```

Create the project. The script asks for the token without showing it and stores it as a GitHub secret.

```bash
scripts/sonar-project.sh
```

**Verify.** `gh secret list` contains `SONAR_TOKEN`, and `gh variable list` contains `SONAR_HOST_URL`, `SONAR_ORGANIZATION` and `SONAR_PROJECT_KEY`.

## Step 5: Create the registry, signing key and publishing role

This step creates everything that a release needs in AWS. It creates no cluster.

![GitHub OIDC, AWS STS, IAM, AWS KMS and Amazon ECR](diagrams/identity-and-signing.png)

| Resource | Configuration | Purpose |
| --- | --- | --- |
| ECR repository `devsecops-eks/app` | Immutable tags, encryption at rest, expiry only for unsigned test images | Stores the images and their signed evidence |
| KMS key `alias/devsecops-eks-sign` | ECC P-256, sign and verify only | Signs the releases. The private key never leaves KMS. |
| IAM role `devsecops-eks-github-publisher` | Trusts one repository, branch and environment | Gives the publish job temporary AWS access |
| GitHub OIDC provider | One for each account | Lets AWS verify the identity tokens of GitHub |

Confirm the account and run the setup.

```bash
export CONFIRM_ACCOUNT=111122223333
scripts/aws-prerequisites.sh
```

**Expected result.** `AWS prerequisites configured. Run scripts/github-variables.sh to configure GitHub.` In a shared account without a GitHub OIDC provider, the script stops first and explains how to [approve its creation](AWS-PERMISSIONS.md#shared-accounts).

The private directory `.state` now contains receipts that prove which resources belong to the project. Keep it, because the cleanup depends on it. If the script stops, follow the [recovery procedure](CLEANUP.md#recover-from-an-incomplete-setup) instead of repeating it.

### Trust between GitHub and AWS

GitHub stores no AWS access key. The publish job requests a signed identity token from GitHub and exchanges it at the AWS Security Token Service (STS) for credentials that expire after 30 minutes. AWS compares every claim with the trust policy in `.state/github-trust.json`:

```json
"Condition": {
  "StringEquals": {
    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
    "token.actions.githubusercontent.com:sub": "repo:your-account@1001/devsecops-eks@2002:environment:release",
    "token.actions.githubusercontent.com:ref": "refs/heads/main",
    "token.actions.githubusercontent.com:repository_id": "2002",
    "token.actions.githubusercontent.com:repository_owner_id": "1001"
  }
}
```

A job on another branch, in another repository or without the `release` environment receives no credentials. The [permission guide](AWS-PERMISSIONS.md#publishing-role) lists every action of the role. It cannot delete images, manage the key or reach the cluster.

**Verify.** The output shows `IMMUTABLE`, then `ECC_NIST_P256 SIGN_VERIFY Enabled`, then the name of the role.

```bash
(
  source scripts/common.sh; load_config; aws_guard
  aws ecr describe-repositories --repository-names "$APP_REPO" --query 'repositories[0].[repositoryName,imageTagMutability]' --output text
  aws kms describe-key --key-id "$KEY_ALIAS" --query 'KeyMetadata.[KeySpec,KeyUsage,KeyState]' --output text
  aws iam get-role --role-name "$ROLE_NAME" --query 'Role.RoleName' --output text
)
```

### Settings in GitHub

Transfer the identifiers of the new resources to the repository. Workflow logs of a public repository are public, so the script stores the account-specific values as secrets, which GitHub masks in the logs.

```bash
scripts/github-variables.sh
```

| Name | Type | Set by |
| --- | --- | --- |
| `AWS_ACCOUNT_ID`, `AWS_PUBLISH_ROLE_ARN`, `AWS_PUBLISH_ROLE_ID`, `KMS_KEY_ARN` | Secret | `github-variables.sh` |
| `SONAR_TOKEN` | Secret | `sonar-project.sh` |
| `AWS_REGION`, `ECR_REPOSITORY` | Variable | `github-variables.sh` |
| `SONAR_HOST_URL`, `SONAR_ORGANIZATION`, `SONAR_PROJECT_KEY` | Variable | `sonar-project.sh` |
| `RELEASE_ENABLED` | Variable | The operator in step 7 |
| `MIN_COVERAGE` | Optional variable | The operator, to raise the coverage limit above 80% |

## Step 6: Validate the security gates

Two workflows separate the validation of a change from the publication of a release.

![Pull request validation and release workflow](diagrams/ci-pipeline.png)

| Workflow | Starts | Jobs |
| --- | --- | --- |
| [ci.yml](../.github/workflows/ci.yml) | For every pull request, and as part of a release | `checks` runs without secrets and without AWS access. |
| [release.yml](../.github/workflows/release.yml) | After a push to `main`, except for changes only in `docs/` or `gitops/`, and on request | `ci` and `sonar` run first. `build` creates and scans the image. `publish` pushes, signs and verifies it. The optional `propose` opens a promotion pull request. |

| Gate | Tool | Checks | Stops the workflow on |
| --- | --- | --- | --- |
| Pinned dependencies | [assert-locks.sh](../scripts/assert-locks.sh) | Actions, images and Python packages | A reference without a full commit ID, digest or hash |
| Gate self-test | [test-security-gates.sh](../scripts/test-security-gates.sh) | The scanners themselves | A scanner that accepts unsafe input |
| Tests | `unittest` | HTTP behaviour, scripts and policies | A failed test |
| Static analysis (SAST) | Semgrep with [local rules](../platform/semgrep.yml) | Application source | Any finding |
| Dependency analysis (SCA) | Trivy | Python packages | A HIGH or CRITICAL vulnerability |
| Configuration | Trivy | Dockerfile and Kubernetes manifests | A HIGH or CRITICAL misconfiguration |
| Secrets | Gitleaks and Trivy | Complete Git history and current files | Any finding |
| Code quality (release only) | SonarQube Cloud | Application source and coverage | Coverage below 80%, a rating below A or an open security hotspot |
| Image (release only) | Trivy | Packages in the built image | A HIGH or CRITICAL vulnerability, with or without a fix |
| Advisories (release only) | [check_advisories.py](../scripts/check_advisories.py) | Alpine packages and the Python interpreter, which Trivy covers only partly | A HIGH, CRITICAL or unrated advisory |
| Artefact integrity (release only) | [verify-build.sh](../scripts/verify-build.sh) | Hashes, run, commit and image ID | Any difference |
| Signed evidence (release only) | [verify-release.sh](../scripts/verify-release.sh) | Signature and attestations in ECR | A missing, additional or different statement |

Confirm that GitHub enforces the gates. Open a pull request with a change that Semgrep must reject. The branch is public, so never use a real secret for this test.

```bash
git switch -c rejected-change
echo 'eval("1")' >>app/server.py
git commit -am "Add an unsafe expression"
git push -u origin HEAD
gh pr create --title "Add an unsafe expression" --body "This pull request must fail."
gh pr checks --watch
gh pr merge --squash
```

**Expected result.** The `checks` job fails, its log names the rule `python-unsafe-eval`, and GitHub refuses the merge. If the first `gh pr checks` command finds no checks yet, repeat it after a few seconds. Close the pull request without merging it.

```bash
gh pr close rejected-change --delete-branch
git switch main
```

## Step 7: Publish a signed release

Enable releases, then start the release workflow for the current commit of `main`.

```bash
gh variable set RELEASE_ENABLED --body true
gh workflow run release.yml --ref main
```

From now on, every merge that changes more than `docs/` or `gitops/` publishes a release if all gates pass.

Select the run by its commit, so that a run of another change cannot take its place.

```bash
git fetch origin main
COMMIT="$(git rev-parse origin/main)"
RUN_ID="$(gh run list --workflow release.yml --commit "$COMMIT" --event workflow_dispatch --limit 1 --json databaseId --jq '.[].databaseId')"
gh run watch "${RUN_ID:?GitHub has not registered the run yet. Repeat the previous command.}" --exit-status
gh run view "$RUN_ID" --json headSha,jobs --jq '.headSha, (.jobs[] | "\(.name): \(.conclusion)")'
```

**Expected result.** The commit matches, and `sonar`, `ci / checks`, `build` and `publish` report `success`. The optional job `propose` is skipped.

![Jobs of a successful release run in GitHub Actions](images/release-run.png)

SonarQube Cloud shows the analysis of the released commit.

![Passed quality gate in SonarQube Cloud](images/quality-gate.png)

### What the build job does

1. The [Dockerfile](../Dockerfile) reduces a Python image, pinned by digest, to the interpreter, the application and four system libraries. The build commands have no network access. The final image has no shell, no package manager and no root user.
2. The script starts the image with the restrictions of the cluster and checks the user, the read-only file system, the HTTP endpoints and a clean exit.
3. It saves the image as `image.tar`. Trivy scans this archive for vulnerabilities and creates the software bill of materials (SBOM) `sbom.cdx.json` in CycloneDX format.
4. The [advisory check](DEPENDENCIES.md#advisory-coverage) covers unfixed Alpine vulnerabilities and the Python interpreter.
5. `SHA256SUMS` records the hash of the archive and of every report. The hash of this file reaches the publish job as a separate job output, so a changed artefact is detected.

### What the publish job does

1. It checks the archive, the reports, the run and the image ID before it requests AWS credentials.
2. It pushes the image with a new tag that names the commit, run and attempt. ECR never overwrites a tag, so a tag always identifies the same image.
3. Cosign signs the digest of the image with the KMS key. It also signs the SBOM and a release attestation, which records the commit, the run, the result of every gate and the hashes of all reports.
4. It reads the signature and both attestations from ECR and verifies them.

![Container supply chain security](diagrams/supply-chain.png)

Download the evidence into a directory for this run. Git ignores `reports/`.

```bash
REPORTS="reports/$RUN_ID"
gh run download "$RUN_ID" -n release-evidence -D "$REPORTS"
jq . "$REPORTS/release.json"
```

`release.json` names the digest, tag, commit, run and attempt. List the components of the image and the gate results that the signature covers.

```bash
jq -r '.components[] | select(.type == "library") | "\(.name) \(.version)"' "$REPORTS/sbom.cdx.json"
jq '{qualityGate, imageScan, advisoryCheck}' "$REPORTS/release-predicate.json"
```

## Step 8: Verify the release

Confirm the evidence independently of the workflow that created it. The verification uses the public key that step 5 exported from KMS, not the key in the downloaded artefact.

```bash
(
  source scripts/common.sh; load_config; aws_guard
  ref="$REGISTRY/$APP_REPO@$(jq -er .digest "$REPORTS/release.json")"
  trap 'docker logout "$REGISTRY"' EXIT
  aws ecr get-login-password | docker login --username AWS --password-stdin "$REGISTRY"
  scripts/verify-release.sh "$STATE/cosign.pub" "$ref" "$REPORTS"
  aws ecr list-image-referrers --repository-name "$APP_REPO" --subject-id "imageDigest=${ref#*@}" \
    --query 'referrers[].[artifactType,digest]' --output text
)
```

**Expected result.** The script prints `Verified` with the image, commit, run and attempt. ECR lists three items of evidence beside the image: the signature, the SBOM attestation and the release attestation.

**Verify a rejection.** Remove the components from a copy of the SBOM and repeat the verification. It must fail with `The signed SBOM differs from the report`.

```bash
(
  source scripts/common.sh; load_config; aws_guard
  ref="$REGISTRY/$APP_REPO@$(jq -er .digest "$REPORTS/release.json")"
  altered="$(mktemp -d)"
  trap 'docker logout "$REGISTRY"; rm -rf "$altered"' EXIT
  cp "$REPORTS"/* "$altered"
  jq '.components = []' "$REPORTS/sbom.cdx.json" >"$altered/sbom.cdx.json"
  aws ecr get-login-password | docker login --username AWS --password-stdin "$REGISTRY"
  scripts/verify-release.sh "$STATE/cosign.pub" "$ref" "$altered" || echo "The altered SBOM was rejected."
)
```

## Step 9: Enable the vulnerability alerts

New vulnerabilities appear after a release has passed its gates. Amazon Inspector scans the stored images again when its data changes. EventBridge forwards HIGH and CRITICAL findings of this repository to an SNS topic, which sends an email.

![Amazon Inspector, EventBridge and SNS](diagrams/vulnerability-alerts.png)

Set `ALERT_EMAIL` in `.env`, then run the setup.

```bash
scripts/inspector-alerts.sh
```

In a dedicated account, the script activates enhanced scanning for the application repository. In a shared account, it never changes the registry rules. If they already cover the application repository but use basic scanning, approve the activation of Inspector for ECR. The script refuses this while other repositories exist in the region.

```bash
ENABLE_INSPECTOR_ECR=yes scripts/inspector-alerts.sh
```

**Expected result.** The output contains `"SubscriptionArn": "pending confirmation"`. Open the confirmation email from AWS and follow its link. Nobody receives an alert before that.

**Verify.** Check the event pattern, then the delivery. The second script adds the name and version of an outdated package to a copy of the release image, waits for the findings and deletes the copy. The copy contains no vulnerable code.

```bash
scripts/test-inspector-pattern.sh
CONFIRM_NEGATIVE_TEST=devsecops-eks scripts/test-inspector-alert.sh "$(jq -er .digest "$REPORTS/release.json")"
```

**Expected result.** The script prints one line with the severity and the CVE number for each finding, and one email arrives for each. The [validation guide](TEST-PLAN.md#inspector-and-notifications) explains how to read the coverage and how long Inspector continues to scan an image.

## Step 10: Create the EKS cluster

eksctl creates the network, the Kubernetes control plane and two worker nodes from one configuration file. Add the cluster settings to `.env`. `ADMIN_CIDR` is the public IPv4 address of the operator, which `curl -fsS https://checkip.amazonaws.com` prints. Only this address reaches the public Kubernetes API endpoint.

```bash
EKS_VERSION=1.37
ADMIN_CIDR=203.0.113.10/32
NODE_TYPE=t3a.medium
```

Create the cluster with one command. It runs until you [delete it](CLEANUP.md).

```bash
scripts/create-cluster.sh
```

| Setting in `.state/eksctl.yaml` | Effect |
| --- | --- |
| `publicAccessCIDRs` with one address, `privateAccess: true` | Limits the public API endpoint and lets the workers use the private one |
| `withOIDC: true` | Lets a Kubernetes service account assume an IAM role |
| `desiredCapacity: 2`, `volumeEncrypted: true`, `ssh.allow: false` | Two workers with encrypted volumes and without SSH access |
| `disableIMDSv1: true`, `disablePodIMDS: true` | Requires session tokens for the instance metadata service and blocks pods from using it, so a pod cannot read the credentials of the worker |
| Tags `Project` and `ProjectOwner` | Identify the resources for the cleanup |

The connection is stored in `.state/kubeconfig`. The default kubeconfig remains unchanged. Use `scripts/kubectl.sh` for every manual command, because it [verifies the account, cluster and connection](TEST-PLAN.md#kubernetes-context-isolation) first.

**Verify.** Both workers are `Ready`.

```bash
scripts/kubectl.sh get nodes
```

## Step 11: Install the cluster add-ons

The add-ons enforce the admission rules, deploy from Git and monitor the application. The installer uses exact chart versions, and the settings in `platform/` select every image by digest. The script can be repeated safely, for example after a change to a file in `platform/`.

```bash
scripts/install-addons.sh
```

| Component | Purpose | Configuration |
| --- | --- | --- |
| Namespace `devsecops` | Runs the application under the `restricted` [Pod Security Standard](https://kubernetes.io/docs/concepts/security/pod-security-standards/) | [namespace.yaml](../platform/namespace.yaml) |
| Kyverno | Verifies the signature and attestations of every image before a pod starts. It reads ECR through its own IAM role. | [kyverno-values.yaml](../platform/kyverno-values.yaml) and [render-policy.py](../scripts/render-policy.py) |
| Argo CD | Applies the approved state from Git and corrects manual changes. It has access to two namespaces only. | [argocd-values.yaml](../platform/argocd-values.yaml) |
| Prometheus | Collects metrics and evaluates two alert rules | [prometheus-values.yaml](../platform/prometheus-values.yaml) |
| Grafana | Shows the dashboard `Sample service` | [grafana-values.yaml](../platform/grafana-values.yaml) and [grafana-dashboard.json](../platform/grafana-dashboard.json) |

**Verify.** Every pod is running, both Kyverno policies are ready, and the native policy that protects against a missing Kyverno exists.

```bash
scripts/kubectl.sh get pods -A
scripts/kubectl.sh get validatingpolicies.policies.kyverno.io,imagevalidatingpolicies.policies.kyverno.io
scripts/kubectl.sh get validatingadmissionpolicybinding devsecops-require-kyverno
```

## Step 12: Test the admission controls

The cluster must reject every image without complete evidence, even if somebody bypasses the pipeline.

![Argo CD synchronisation and Kyverno admission control](diagrams/gitops-admission.png)

Publish an unsigned test image and note the digest that the script prints. The lifecycle rule of the repository deletes the image after seven days.

```bash
CONFIRM_NEGATIVE_TEST=devsecops-eks scripts/unsigned-candidate.sh
```

Pass the signed digest and the unsigned digest to the test. It uses server-side dry runs, so no pod starts.

```bash
UNSIGNED_DIGEST=digest-from-the-previous-command
scripts/test-admission.sh "$(jq -er .digest "$REPORTS/release.json")" "$UNSIGNED_DIGEST"
```

**Expected result.** The cluster accepts the release and rejects a public image, a mutable tag and the unsigned image. The last line is `Kyverno positive and negative server-side admission tests passed.`

| Rejected image | Message |
| --- | --- |
| Another registry, a tag, or a tag combined with a digest | `Every workload image must be a digest from the approved immutable repository.` |
| Unsigned, signed with another key, or with the copied evidence of another image | `The image requires a signature from the trusted release key.` |
| Without an SBOM | `The image requires a signed CycloneDX SBOM.` |
| With the SBOM of another image | `The signed SBOM must describe this image.` |
| Without a release attestation | `The image requires one signed release attestation.` |
| With a failed or missing gate result | `The signed release attestation must report PASS for every gate.` |
| Any image after a Kyverno policy was deleted | `Kyverno does not currently enforce the release policies.` |
| Any image while Kyverno is stopped | ``no params found for policy binding with `Deny` parameterNotFoundAction`` |

The [local admission test](TEST-PLAN.md#local-admission-test) covers all of these cases without AWS, together with an unavailable registry and withdrawn evidence.

## Step 13: Deploy through GitOps

Git holds the approved state. A pull request selects the release, and Argo CD applies it. Neither GitHub nor the pipeline has access to the cluster.

Create the promotion pull request from a clean checkout of `main`.

```bash
git switch main
git pull --ff-only
scripts/promote.sh "$REPORTS/release.json"
```

The change contains only the image digest and the source commit in [deployment.yaml](../gitops/app/deployment.yaml). The name `registry.invalid/devsecops` stands for the private registry, because its address contains the AWS account ID. Argo CD adds the [real address](ARCHITECTURE.md#private-registry-address) inside the cluster.

Review the digest, the source commit and the Inspector findings, then merge.

```bash
gh pr diff
gh pr checks --watch
gh pr merge --squash --delete-branch
```

Connect Argo CD to the repository once. Later promotions need no further command. The script refuses a manifest that names no release or a release that the registry does not contain.

```bash
git switch main
git pull --ff-only
scripts/bootstrap-gitops.sh
```

The script creates an Argo CD project, which accepts only this repository, namespace and three resource types, and an Application with automatic synchronisation, pruning and self-healing. For a private GitHub repository, first give Argo CD a [read-only credential](https://argo-cd.readthedocs.io/en/stable/operator-manual/declarative-setup/#repositories) for the exact HTTPS address and keep it outside Git.

**Verify.** The script waits for the rollout and checks the digest, the pods, the version of the service and the metrics endpoint. Messages with `Failed to connect` are normal while a check waits for its tunnel.

```bash
scripts/validate-deployment.sh "$(jq -er .digest "$REPORTS/release.json")"
```

**Expected result.** `Deployment converged and smoke checks passed.`

To open the web interface, start a tunnel and visit `https://localhost:8081`. The user name is `admin`. The chart stores the initial password in the Secret `argocd-initial-admin-secret`, so read it only in a private terminal and change it after the first login.

```bash
scripts/kubectl.sh -n argocd port-forward svc/argocd-server 8081:443
```

![Synchronised application in Argo CD](images/argocd-application.png)

## Step 14: Check the monitoring

Prometheus and Grafana show whether the release works after the rollout.

![Prometheus and Grafana monitoring](diagrams/monitoring.png)

```bash
scripts/validate-monitoring.sh
```

**Expected result.** Prometheus reaches both pods, both alert rules are healthy, Grafana rejects anonymous access, and every dashboard query returns data. The last line is `Monitoring checks passed.`

Open the dashboard `Sample service` at `http://localhost:3000` with the user name `admin`. The password is in the Secret `monitoring/grafana` under the key `admin-password`.

```bash
scripts/kubectl.sh -n monitoring port-forward svc/grafana 3000:80
```

| Alert | Condition |
| --- | --- |
| `SampleUnavailable` | Prometheus reaches no application pod for two minutes. |
| `SampleReplicasMissing` | Fewer pods than requested are available for five minutes. |

The alerts appear in Prometheus and Grafana only, because Alertmanager is not installed. Prometheus keeps its data for one day and loses it when its pod restarts. For its own web interface, forward `svc/prometheus-server` with the ports `9090:80`.
