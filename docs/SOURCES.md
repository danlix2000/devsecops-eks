# Official references

Use the documentation for the installed versions. The [dependency inventory](DEPENDENCIES.md) lists the locked releases and publisher advisories.

## GitHub Actions and analysis

- [GitHub OIDC subject formats](https://docs.github.com/en/actions/reference/security/oidc) and [AWS trust configuration](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws)
- [GitHub environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments) and [environment API](https://docs.github.com/en/rest/deployments/environments)
- [SonarQube scan action](https://github.com/SonarSource/sonarqube-scan-action) and [SonarQube Cloud integration](https://docs.sonarsource.com/sonarqube-cloud/getting-started/github)
- [Protected branches](https://docs.github.com/en/rest/branches/branch-protection) and [commit email addresses](https://docs.github.com/en/account-and-profile/how-tos/email-preferences/setting-your-commit-email-address)
- [Semgrep CLI](https://semgrep.dev/docs/cli-reference), [Gitleaks](https://github.com/gitleaks/gitleaks) and [Trivy](https://trivy.dev/docs/latest/)

## AWS identity and permissions

- [IAM roles for GitHub](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html), [condition keys for OIDC federation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html) and [service authorisation reference](https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html)
- [KMS key policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html) and [key deletion](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)
- [SNS access policies](https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-language-api-permissions-reference.html) and [EventBridge resource policies](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html)

## Registry, signing and findings

- [ECR lifecycle policies](https://docs.aws.amazon.com/AmazonECR/latest/userguide/LifecyclePolicies.html), [deletion of signatures and other artefacts](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-artifact-delete.html) and [repository permissions for a push](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-push-iam.html)
- [ECR tag immutability](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-tag-mutability.html), [image referrers](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ListImageReferrers.html) and [registry scanning configuration](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_PutRegistryScanningConfiguration.html)
- [ECR enhanced scanning](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-scanning-enhanced.html), [scan filters](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-scanning-filters.html) and [Inspector events](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-scanning-enhanced-events.html)
- [Inspector scan periods for ECR](https://docs.aws.amazon.com/inspector/latest/user/scanning-ecr.html) and [EventBridge input transformation](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-transform-target-input.html)
- [Deletion of SNS topics and subscriptions](https://docs.aws.amazon.com/sns/latest/dg/sns-delete-subscription-topic.html)
- [Cosign key management](https://docs.sigstore.dev/cosign/key_management/overview/), [container signatures](https://docs.sigstore.dev/cosign/signing/signing_with_containers/), [bundles](https://docs.sigstore.dev/about/bundle/) and [SBOMs](https://docs.sigstore.dev/cosign/signing/other_types/)

## Cluster operations

- [EKS version support](https://docs.aws.amazon.com/eks/latest/userguide/kubernetes-versions.html), [version status fields](https://docs.aws.amazon.com/eks/latest/APIReference/API_ClusterVersionInformation.html), [deletion of managed node groups](https://docs.aws.amazon.com/eks/latest/userguide/delete-managed-node-group.html), [eksctl](https://eksctl.io/) and [AWS CLI kubeconfig options](https://docs.aws.amazon.com/cli/latest/reference/eks/update-kubeconfig.html)
- [Helm compatibility](https://helm.sh/docs/topics/version_skew/) and [security advisories](https://github.com/helm/helm/security/advisories)
- [Kyverno ValidatingPolicy](https://kyverno.io/docs/policy-types/validating-policy/), [ImageValidatingPolicy](https://kyverno.io/docs/policy-types/image-validating-policy/) and [migration from ClusterPolicy](https://kyverno.io/docs/guides/migration-to-cel/)
- [Kubernetes ValidatingAdmissionPolicy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/) and [Kind](https://kind.sigs.k8s.io/)
- [Argo CD automated synchronisation](https://argo-cd.readthedocs.io/en/stable/user-guide/auto_sync/), [Kustomize options](https://argo-cd.readthedocs.io/en/stable/user-guide/kustomize/), [cluster settings for one namespace](https://argo-cd.readthedocs.io/en/stable/operator-manual/declarative-setup/#clusters), [controller advisories](https://github.com/argoproj/argo-cd/security/advisories) and [chart advisories](https://github.com/argoproj/argo-helm/security/advisories)
- [Prometheus configuration](https://prometheus.io/docs/prometheus/latest/configuration/configuration/), [chart settings](https://github.com/prometheus-community/helm-charts/tree/main/charts/prometheus), [kube-state-metrics](https://github.com/kubernetes/kube-state-metrics/tree/main/docs) and [security advisories](https://github.com/prometheus/prometheus/security/advisories)
- [Grafana provisioning](https://grafana.com/docs/grafana/latest/administration/provisioning/) and [chart settings](https://github.com/grafana-community/helm-charts/tree/main/charts/grafana)

## Diagrams

- [AWS Architecture Icons](https://aws.amazon.com/architecture/icons/), [draw.io](https://www.drawio.com/) and the [sources of the product logos](ARCHITECTURE.md#diagram-symbols)
