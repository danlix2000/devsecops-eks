# Dependency verification

The workflows and lock files define the executable versions. Before enabling a release, check each reference against the publisher, review current advisories and run the [validation procedures](TEST-PLAN.md). Keep release and promotion disabled if any reference or compatibility check is unresolved.

## GitHub Actions

The [CI](../.github/workflows/ci.yml) and [release](../.github/workflows/release.yml) workflows pin external actions to full commit IDs. The reusable CI workflow runs from the calling commit.

| Publisher release | Commit | Security review |
| --- | --- | --- |
| [actions/checkout v7.0.1](https://github.com/actions/checkout/releases/tag/v7.0.1) | [`3d3c42e5aac5ba805825da76410c181273ba90b1`](https://github.com/actions/checkout/commit/3d3c42e5aac5ba805825da76410c181273ba90b1) | [Advisories](https://github.com/actions/checkout/security/advisories) |
| [actions/setup-python v7.1.0](https://github.com/actions/setup-python/releases/tag/v7.1.0) | [`6d4fd22b20465ccc0f7354476588e8df7c9ca0e0`](https://github.com/actions/setup-python/commit/6d4fd22b20465ccc0f7354476588e8df7c9ca0e0) | [Advisories](https://github.com/actions/setup-python/security/advisories) |
| [actions/upload-artifact v7.0.2](https://github.com/actions/upload-artifact/releases/tag/v7.0.2) | [`cf430e030ddbb5b0abf93d22962f4752f3646cd9`](https://github.com/actions/upload-artifact/commit/cf430e030ddbb5b0abf93d22962f4752f3646cd9) | [Advisories](https://github.com/actions/upload-artifact/security/advisories) |
| [actions/download-artifact v8.0.2](https://github.com/actions/download-artifact/releases/tag/v8.0.2) | [`9000827ccba6bdab643e8b6fd33ac0654aef8333`](https://github.com/actions/download-artifact/commit/9000827ccba6bdab643e8b6fd33ac0654aef8333) | [Advisories](https://github.com/actions/download-artifact/security/advisories) |
| [actions/create-github-app-token v3.5.0](https://github.com/actions/create-github-app-token/releases/tag/v3.5.0) | [`acaece7d8da19e4b5d04e168913c70a76932682e`](https://github.com/actions/create-github-app-token/commit/acaece7d8da19e4b5d04e168913c70a76932682e) | [Advisories](https://github.com/actions/create-github-app-token/security/advisories) |
| [aws-actions/configure-aws-credentials v6.3.3](https://github.com/aws-actions/configure-aws-credentials/releases/tag/v6.3.3) | [`789683517d297d8e6dae7a179e3ab5483a61a739`](https://github.com/aws-actions/configure-aws-credentials/commit/789683517d297d8e6dae7a179e3ab5483a61a739) | [Advisories](https://github.com/aws-actions/configure-aws-credentials/security/advisories) |
| [sigstore/cosign-installer v4.1.4](https://github.com/sigstore/cosign-installer/releases/tag/v4.1.4) | [`881c63bd87e38389154debd8331404ce7ca8a3ab`](https://github.com/sigstore/cosign-installer/commit/881c63bd87e38389154debd8331404ce7ca8a3ab) | [Security page](https://github.com/sigstore/cosign-installer/security) |
| [SonarSource/sonarqube-scan-action v9.0.0](https://github.com/SonarSource/sonarqube-scan-action/releases/tag/v9.0.0) | [`df8fcbf68e4d0aa897a60b23717c13dec6bfe079`](https://github.com/SonarSource/sonarqube-scan-action/commit/df8fcbf68e4d0aa897a60b23717c13dec6bfe079) | [Advisories](https://github.com/SonarSource/sonarqube-scan-action/security/advisories) |

For each action, resolve the version comment through the publisher's repository and compare the full commit ID. A short prefix or another project's pin is insufficient. In particular, check the [Cosign installer tag](https://api.github.com/repos/sigstore/cosign-installer/commits/v4.1.4) before trusting the bootstrap verifier. Review the action source, permissions and downloaded binaries before running any workflow, including checkout.

- Verify upload and download compatibility, archive extraction and the [download action security advisory](https://github.com/actions/download-artifact/security/advisories/GHSA-cxww-7g56-2vh6).
- Confirm that the AWS action enforces `allowed-account-ids`. Retain the independent STS account check. Only the protected publishing job needs OIDC permission.
- The [App token action](https://github.com/actions/create-github-app-token/blob/main/action.yml) receives a private key and `GITOPS_APP_ID` through its deprecated `app-id` input. Check input support before upgrading.
- The [SonarQube action](https://github.com/SonarSource/sonarqube-scan-action/releases) selects Scanner CLI 8.5.0.16571. Keep signature verification enabled and require a successful quality gate. Check [scanner advisories](https://github.com/SonarSource/sonar-scanner-cli/security/advisories) and server compatibility.

## Container images

[tool-images.env](../tool-images.env) pins multi-platform image indexes. On Docker Hub, compare the index digest separately from the platform manifest digest. A digest identifies content. Verify its origin and scan the selected Linux amd64 image independently.

| Release and registry evidence | Index SHA-256 |
| --- | --- |
| [Docker Official Image Python 3.13.18-alpine3.25](https://hub.docker.com/layers/library/python/3.13.18-alpine3.25/images/sha256-8f4d8ec8d5b2dfa4e337d6d8daf296a1f71203635ba2a1986873e3f617ec8391) | `2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e` |
| [Trivy 0.77.0 on GHCR](https://github.com/aquasecurity/trivy/pkgs/container/trivy) | `6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36` |
| [Semgrep 1.190.0 on Docker Hub](https://hub.docker.com/layers/semgrep/semgrep/1.190.0/images/sha256-0c0fe9fef107f51e1f5b14be4214f6763da376af817efef17e30a859671dbdf9) | `7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402` |
| [Gitleaks 8.30.1 on GHCR](https://github.com/gitleaks/gitleaks/pkgs/container/gitleaks) | `c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f` |
| [Cosign 3.1.7 on GHCR](https://github.com/sigstore/cosign/pkgs/container/cosign%2Fcosign) | `14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d` |
| [zot 2.1.24 on GHCR](https://github.com/project-zot/zot/releases/tag/v2.1.24) | `d471b023e81a1654d0c8bc85034d6424a50186af06aeb4f3ea75b69cb75d6568` |
| [Kind node 1.37.0 for Kind 0.33.0](https://github.com/kubernetes-sigs/kind/releases/tag/v0.33.0) | `a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5` |

Only the [local admission test](TEST-PLAN.md#local-admission-test) uses the last three images. The zot registry provides the [OCI referrers API](https://github.com/opencontainers/distribution-spec/blob/main/spec.md#listing-referrers), as ECR does.

Use the pinned references to pull and inspect the target platform on a trusted Docker host.

```bash
(
  source scripts/common.sh; load_tool_images
  for ref in "$BASE_IMAGE" "$TRIVY_IMAGE" "$SEMGREP_IMAGE" "$GITLEAKS_IMAGE" "$COSIGN_IMAGE" "$REGISTRY_IMAGE" "$KIND_IMAGE"
  do
    docker pull --platform linux/amd64 "$ref"
    test "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$ref")" = linux/amd64
  done
)
```

Review [Aqua's documented registry](https://trivy.dev/docs/latest/getting-started/installation/) and [Trivy advisories](https://github.com/aquasecurity/trivy/security/advisories), including the [compromised releases](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23) and [downloaded artefact vulnerability](https://github.com/aquasecurity/trivy/security/advisories/GHSA-mcj4-mphf-j9ff). Check [Semgrep](https://github.com/semgrep/semgrep/security/advisories) and [Gitleaks](https://github.com/gitleaks/gitleaks/security/advisories) separately. Refresh Trivy's vulnerability and Java databases before scanning.

### Runtime image

The [Dockerfile](../Dockerfile) reduces the Python image to the interpreter, the application and the system libraries they load: musl, zlib, bzip2 and xz. The build commands have no network access, and Docker downloads only the pinned [package update](#package-update). The build uses `apk` to change system packages, which keeps the package database consistent with the installed files. Never delete or edit that database, because Trivy would then report an incomplete inventory. The build also compiles the standard library to bytecode. Without this step, each start on the read-only file system repeats the compilation and can exceed the health check timeout at the deployed CPU limit.

| Removed component | Reason |
| --- | --- |
| pip and the `ensurepip` wheel | Both contain vendored copies of packages such as msgpack, urllib3 and setuptools. The application installs nothing at runtime. |
| BusyBox and apk-tools | The application needs no shell or package manager. |
| SQLite, OpenSSL and the `pyexpat` module | The application does not use databases, TLS or XML. CPython compiles its own copy of Expat into `pyexpat`, where package scanners cannot detect it. |
| Other unused libraries, their extension modules, CA certificates and time zone data | Removing them reduces the number of packages to review. |

Imports of `ssl`, `sqlite3`, `ctypes` and `xml.parsers.expat` therefore fail. Before adding a feature that needs one of them, restore the package and module in the Dockerfile, review their advisories and update the runtime check in the [build script](../scripts/build-scan.sh).

The final stage copies the reduced file system into new layers, so the image does not distribute the removed files. The build script confirms that the build stage extends the pinned base layers and that the final image inherits none of them. It then [compares both file systems](../scripts/compare_filesystems.py). Only the application files may differ, and they must match the checkout.

### Package update

The pinned base image contains musl 1.2.6-r7, which is affected by [CVE-2026-162324](https://www.cve.org/CVERecord?id=CVE-2026-162324). The Dockerfile therefore installs [musl 1.2.6-r9](https://pkgs.alpinelinux.org/package/v3.25/main/x86_64/musl) from the Alpine repository. Docker checks the SHA-256 value of the package, and `apk` verifies its signature against the Alpine keys in the base image.

The build fails in two cases:

- The base image already includes this musl release or a later one. Remove the update from the Dockerfile and list `musl` in the `apk add` command instead.
- Alpine replaced the package with a newer revision and removed the pinned file. Review the new revision, then change its version and checksum.

Before pinning a new revision, verify its signature with the pinned base image:

```bash
(
  set -e
  source tool-images.env
  package=musl-1.2.6-r9.apk
  directory="$(mktemp -d)"
  trap 'rm -rf "$directory"' EXIT
  curl -fsS -o "$directory/$package" "https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/$package"
  docker run --rm --network none -v "$directory:/packages:ro" "$BASE_IMAGE" apk verify "/packages/$package"
  sha256sum "$directory/$package"
)
```

### Advisory coverage

A clean Trivy scan has two limits for this image. [Trivy does not report unfixed vulnerabilities for Alpine](https://trivy.dev/docs/latest/guide/coverage/os/alpine/). It also cannot detect CPython, because the official image compiles the interpreter from source. The SBOM omits the interpreter for the same reason, so the build metadata records its version.

The [advisory check](../scripts/check_advisories.py) covers both gaps. It reads the package inventory and interpreter version from `image-scan.json` and `build.json`. The build script runs it before writing the checksum manifest. To repeat it for the evidence of an earlier run, write the new report outside the evidence directory.

```bash
python3 -I scripts/check_advisories.py "$REPORTS" >reports/repeated-advisories.json
```

| Source | Purpose |
| --- | --- |
| [Debian security tracker](https://security-tracker.debian.org/tracker/) | Finds advisories that are unfixed, fixed in a later upstream release or patched in the same release |
| [Alpine security tracker](https://security.alpinelinux.org/) | Finds advisories whose affected version range includes the installed release |
| [Alpine fix database](https://secdb.alpinelinux.org/) | Clears an advisory only when Alpine fixed the installed package revision or an earlier one |
| [OSV](https://osv.dev/) with the [Python advisory database](https://github.com/psf/advisory-database) | Finds advisories that affect the commit of the CPython release tag |
| [CVE records](https://www.cve.org/) | Provides the highest published CVSS severity |

Any HIGH or CRITICAL advisory fails the check, whether or not a fix exists. An unrated advisory also fails, because its severity is unknown. The check fails if a source is unavailable or no longer reports a known advisory for an older release. The report lists lower severities for review. An unfixed advisory has no exception. To resolve a failure, update the base image or the [affected package](#package-update), remove the affected component or wait for the publisher to rate the advisory.

The checksum manifest includes `advisories.json`, so a changed report fails verification before publication. The signed release attestation records the report's SHA-256 value and an `advisoryCheck` claim, which the admission policy requires. The report describes the advisories published at its `checkedAt` time. Repeat the check before promoting an older release. When adding an Alpine package, map it to its Debian source package in the script. An unmapped package fails the check.

### Reviewed fixes

Alpine can release a fix before its fix database lists the advisory. The check then reports an image that already contains the fix. The file [reviewed-fixes.json](../platform/reviewed-fixes.json) records such a fix for one advisory in one exact package version. The advisory stays in the report with its severity, the discrepancy and the official sources. Any other package version or advisory still fails the check.

The current record covers CVE-2026-162324 in musl 1.2.6-r9. The Alpine fix database, which Trivy also uses, does not list this advisory. The following evidence confirms the fix:

- The [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-162324) refers to the [announcement by the musl maintainer](https://www.openwall.com/lists/oss-security/2026/12/30/2), which includes the patch.
- Alpine applies an [identical patch](https://gitlab.alpinelinux.org/alpine/aports/-/blob/f38c79623bcab99467ca6e99bc76a85f6bdd0ba7/main/musl/CVE-2026-107891-2.patch). The signed package names this Alpine commit as its source.
- The build runs a [regression test](../scripts/check_regcomp.py) with the C library of the final image. The same test crashes with the musl release in the base image.

Confirm the same points before adding another record. The check also fails when a record matches no finding. If Alpine now lists the advisory, remove the record. If the package version changed, review the new version before updating the record.

### Changing the base image

When selecting another base image, confirm that Trivy recognises the operating system and lists its packages. A scan of an unsupported or minimal distribution can finish without findings because it detected no packages. Check the [Alpine release support dates](https://alpinelinux.org/releases/) independently if Trivy logs that the version is not on its end-of-life list.

## Python packages

CI uses [CPython 3.13.18](https://www.python.org/downloads/release/python-31318/). Confirm [interpreter support](https://devguide.python.org/versions/) and [runner availability](https://github.com/actions/python-versions/releases) before changing it. The application has no third-party runtime dependencies.

[requirements-dev.txt](../requirements-dev.txt) permits the CPython 3.12 and 3.13 Linux x86-64 glibc wheels for [coverage 7.18.0](https://pypi.org/project/coverage/7.18.0/#files) and [PyYAML 6.0.5](https://pypi.org/project/PyYAML/6.0.5/#files). Compare both SHA-256 values per package with the publisher's wheel records in that order. Dependabot does not select these two values, so its pull requests for the packages fail the lock check. Update the version and both values in a separate branch instead. [PyYAML 6.0.5](https://github.com/yaml/pyyaml/releases/tag/6.0.5) limits base-60 integer parsing to address CVE-2026-142207. Check [coverage advisories](https://github.com/coveragepy/coveragepy/security/advisories) and [PyYAML advisories](https://github.com/yaml/pyyaml/security/advisories).

The [CI installer](../scripts/setup-ci-python.sh) validates the manifests before invoking pip in an isolated virtual environment. It requires [hash checking and binary wheels](https://pip.pypa.io/en/stable/topics/secure-installs/) and runs `pip check`. The [lock validator](../scripts/python_locks.py) rejects PyYAML versions below 6.0.5. Its `--check-installed` option checks the imported versions and requires both modules to reside in the virtual environment. When introducing a dependency, include its transitive requirements and review the validator, scan inventory and image build together.

## Signing and admission

| Component | Version | Selected by |
| --- | --- | --- |
| [Cosign](https://github.com/sigstore/cosign/releases/tag/v3.1.7) | 3.1.7 | [Release workflow](../.github/workflows/release.yml) and `COSIGN_IMAGE` |
| [Kyverno](https://github.com/kyverno/kyverno/releases/tag/v1.20.0) | 1.20.0 (chart 3.10.0) | `KYVERNO_CHART_VERSION` in [config.env.example](../config.env.example) |
| Kubernetes | 1.34 to 1.37 | [Kyverno 1.20 support range](https://kyverno.io/blog/2026/11/12/announcing-kyverno-release-1.20/). On EKS, select a version that is also in [standard support](https://docs.aws.amazon.com/eks/latest/userguide/kubernetes-versions.html). |

Kyverno 1.20 does not run `ClusterPolicy` resources. The [policies](ARCHITECTURE.md#admission-controls) use the `policies.kyverno.io/v1` API and require a chart that provides it.

Cosign 3 and Kyverno must agree on the evidence format. Cosign 3 stores [Sigstore bundles](https://docs.sigstore.dev/about/bundle/) as OCI 1.1 referrers. Cosign 2 stores signatures and attestations under `.sig` and `.att` tags. The policy rejects Cosign 2 evidence, because Kyverno 1.20 does not accept those attestations without a transparency log entry. Sign images with Cosign 3 again if they have only Cosign 2 evidence.

The [signing configuration](../platform/signing-config.json) selects no transparency log or timestamp service, so signing sends no release metadata to public services. Verification therefore uses `--rekor-threshold=0`, and Cosign warns that transparency log checks are skipped.

Review the [Cosign advisories](https://github.com/sigstore/cosign/security/advisories) before changing the version. Cosign releases before 3.1.6 can [accept a forged legacy attestation](https://github.com/sigstore/cosign/security/advisories/GHSA-m887-h3mp-ww97) or [an attestation in place of a signature](https://github.com/sigstore/cosign/security/advisories/GHSA-8984-84r5-8mvx). Use 3.1.7 for manual verification. Review the [Kyverno advisories](https://github.com/kyverno/kyverno/security/advisories) as well.

Repeat the [local admission test](TEST-PLAN.md#local-admission-test) after changing Cosign, Kyverno, the policies or the signing configuration. It cannot confirm the following conditions, which need an approved AWS account. Each release checks the first two when it verifies its evidence from ECR.

- KMS signs with the [`ECC_NIST_P256` key](https://docs.sigstore.dev/cosign/key_management/overview/), and the exported public key verifies the result.
- ECR stores the Sigstore bundles as referrers beside an image with an immutable tag and returns them for its digest. ECR authorises [ListImageReferrers](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ListImageReferrers.html) through `ecr:BatchGetImage`, which both roles have.
- The Kyverno service account assumes its IAM role and reads the repository. The [installer](../scripts/install-addons.sh) checks the account name and role annotation.

## Cluster add-ons

The installer uses exact chart versions from [config.env.example](../config.env.example). The files in `platform/` select every container image by digest, so a changed tag cannot replace a reviewed image.

| Component | Version | Chart | Settings |
| --- | --- | --- | --- |
| [Kyverno](https://github.com/kyverno/kyverno/security/advisories) | 1.20.0 | `kyverno` 3.10.0 | [kyverno-values.yaml](../platform/kyverno-values.yaml) |
| [Argo CD](https://github.com/argoproj/argo-cd/security/advisories) | 3.6.7 | `argo-cd` 10.20.15 | [argocd-values.yaml](../platform/argocd-values.yaml) |
| [Prometheus](https://github.com/prometheus/prometheus/security/advisories) | 3.17.0 | `prometheus` 31.3.4 | [prometheus-values.yaml](../platform/prometheus-values.yaml) |
| [kube-state-metrics](https://github.com/kubernetes/kube-state-metrics/releases) | 2.21.0 | Part of `prometheus` | [prometheus-values.yaml](../platform/prometheus-values.yaml) |
| [Grafana](https://grafana.com/security/security-advisories/) | 13.4.1 | `grafana` 15.7.1 from [grafana-community](https://github.com/grafana-community/helm-charts) | [grafana-values.yaml](../platform/grafana-values.yaml) |

Argo CD before 3.6.7 has [critical vulnerabilities](https://github.com/argoproj/argo-cd/security/advisories). Before changing a version:

1. Read the advisories and the supported Kubernetes versions of the new release.
2. Resolve each new digest from the publisher's registry with `docker buildx imagetools inspect`. Kyverno and Argo CD sign their images, so [verify the signature](https://argo-cd.readthedocs.io/en/stable/operator-manual/signed-release-assets/) of the digest.
3. Render the chart with the settings. Check that every image has a digest, that every Service has the type `ClusterIP` and that no new cluster role appears.
4. Repeat the [local admission test](TEST-PLAN.md#local-admission-test) for Kyverno and the [monitoring check](TEST-PLAN.md#monitoring) for the other components.

## Updating locks

Change only the intended action or image references to reviewed release tags in a local working copy. Run `scripts/lock-dependencies.sh` with authenticated GitHub CLI and Docker access. The resolver leaves existing immutable references unchanged. Review the resolved values, update version comments and check every affected publisher record independently.

Use `scripts/assert-locks.sh` for offline validation. It checks reference structure, permitted image repositories and package inventory. It cannot authenticate a publisher or prove that a package is safe. Repeat the [local and scanner checks](TEST-PLAN.md#local-checks) before accepting changes.
