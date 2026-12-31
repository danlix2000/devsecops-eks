#!/usr/bin/env bash
# Create the registry, signing key and publishing role. This script does not change GitHub.
set -Eeuo pipefail
source "$(dirname "$0")/common.sh"
load_config; aws_guard; confirm_account; need openssl
[[ ! -e "$STATE/aws.started" ]] || die "A setup has already started. Follow docs/CLEANUP.md before another setup."
# Check the GitHub dependencies before creating any AWS resource.
claims="$("$ROOT/scripts/github-claims.sh")" || die "The GitHub repository is not ready"
printf '%s\n' "$claims"
project_owner="$(ownership init)"
ownership preflight publish
tags=("Key=Project,Value=$PROJECT_NAME" "Key=ProjectOwner,Value=$project_owner")
role_arn="arn:aws:iam::$AWS_ACCOUNT_ID:role/$ROLE_NAME"
provider="arn:aws:iam::$AWS_ACCOUNT_ID:oidc-provider/token.actions.githubusercontent.com"
# An account has one provider for GitHub, and other projects can use it. Never change an existing provider.
provider_exists=yes
if aws iam get-open-id-connect-provider --open-id-connect-provider-arn "$provider" > "$STATE/provider.json" 2>"$STATE/provider-error.log"; then
  jq -e '.ClientIDList|index("sts.amazonaws.com")' "$STATE/provider.json" >/dev/null || die "The existing provider lacks the STS audience. Do not modify a shared provider."
else
  grep -Fq "An error occurred (NoSuchEntity)" "$STATE/provider-error.log" || die "OIDC provider lookup failed"
  [[ "$ACCOUNT_USE" == dedicated || "${CREATE_OIDC_PROVIDER:-}" == yes ]] ||
    die "The shared account has no GitHub OIDC provider. Agree on its creation with the other projects, then set CREATE_OIDC_PROVIDER=yes."
  provider_exists=no
fi
touch "$STATE/aws.started"
create_resource app-repo.json aws ecr create-repository --repository-name "$APP_REPO" --image-tag-mutability IMMUTABLE --encryption-configuration encryptionType=AES256 --tags "${tags[@]}"
aws ecr put-lifecycle-policy --repository-name "$APP_REPO" --lifecycle-policy-text "file://$ROOT/platform/ecr-lifecycle.json" >"$STATE/app-lifecycle.json"
app_arn="$(jq -r .repository.repositoryArn "$STATE/app-repo.json")"
# IAM policies can delegate key administration, but only the publishing role can sign.
jq -n --arg root "arn:aws:iam::$AWS_ACCOUNT_ID:root" --arg role "$role_arn" '{
  Version:"2012-10-17", Statement:[
    {Sid:"AdministerKey",Effect:"Allow",Principal:{AWS:$root},Resource:"*",Action:["kms:DescribeKey","kms:GetPublicKey","kms:GetKeyPolicy","kms:PutKeyPolicy","kms:ListKeyPolicies","kms:ListGrants","kms:ListResourceTags","kms:TagResource","kms:UntagResource","kms:CreateAlias","kms:UpdateAlias","kms:DeleteAlias","kms:UpdateKeyDescription","kms:EnableKey","kms:DisableKey","kms:ScheduleKeyDeletion","kms:CancelKeyDeletion"]},
    {Sid:"SignReleases",Effect:"Allow",Principal:{AWS:$root},Resource:"*",Action:"kms:Sign",Condition:{ArnEquals:{"aws:PrincipalArn":$role}}}
  ]
}' > "$STATE/key-policy.json"
create_resource key.json aws kms create-key --key-spec ECC_NIST_P256 --key-usage SIGN_VERIFY --description "$PROJECT_NAME signing key" --policy "file://$STATE/key-policy.json" --tags TagKey=Project,TagValue="$PROJECT_NAME" TagKey=ProjectOwner,TagValue="$project_owner"
key_arn="$(jq -r .KeyMetadata.Arn "$STATE/key.json")"
key_id="$(jq -r .KeyMetadata.KeyId "$STATE/key.json")"
aws kms create-alias --alias-name "$KEY_ALIAS" --target-key-id "$key_id"
touch "$STATE/key-alias-created"
if [[ "$provider_exists" == no ]]; then
  create_provider=(aws iam create-open-id-connect-provider --url https://token.actions.githubusercontent.com --client-id-list sts.amazonaws.com)
  if [[ "$ACCOUNT_USE" == shared ]]; then
    # Every project can use this provider. Without ownership tags and a receipt, cleanup can never delete it.
    "${create_provider[@]}" >"$STATE/shared-provider.json"
  else
    create_resource provider-created.json "${create_provider[@]}" --tags "${tags[@]}"
  fi
fi
# AWS checks the branch and the numeric IDs independently of the environment settings and repository names in GitHub.
jq -n --arg provider "$provider" --argjson claims "$claims" '{
  Version:"2012-10-17", Statement:[{Effect:"Allow",Principal:{Federated:$provider},Action:"sts:AssumeRoleWithWebIdentity",
    Condition:{StringEquals:($claims + {aud:"sts.amazonaws.com"} | with_entries(.key |= "token.actions.githubusercontent.com:" + .))}}]
}' > "$STATE/github-trust.json"
# Cosign stores the signature and attestations beside the image as untagged OCI referrers.
jq -n --arg app "$app_arn" --arg key "$key_arn" '{
  Version:"2012-10-17", Statement:[
    {Sid:"Authenticate",Effect:"Allow",Action:"ecr:GetAuthorizationToken",Resource:"*"},
    {Sid:"PublishRelease",Effect:"Allow",Action:["ecr:BatchCheckLayerAvailability","ecr:InitiateLayerUpload","ecr:UploadLayerPart","ecr:CompleteLayerUpload","ecr:PutImage","ecr:BatchGetImage","ecr:GetDownloadUrlForLayer","ecr:DescribeImages"],Resource:$app},
    {Sid:"SignReleases",Effect:"Allow",Action:["kms:Sign","kms:GetPublicKey","kms:DescribeKey"],Resource:$key}
  ]
}' > "$STATE/publish-policy.json"
create_resource github-role.json aws iam create-role --role-name "$ROLE_NAME" --assume-role-policy-document "file://$STATE/github-trust.json" --max-session-duration 3600 --tags "${tags[@]}"
aws iam put-role-policy --role-name "$ROLE_NAME" --policy-name PublishAndSign --policy-document "file://$STATE/publish-policy.json"
aws kms get-public-key --key-id "$key_arn" --query PublicKey --output text | base64 --decode > "$STATE/public.der"
openssl pkey -pubin -inform DER -in "$STATE/public.der" -out "$STATE/cosign.pub"
echo "AWS prerequisites configured. Run scripts/github-variables.sh to configure GitHub. Cluster creation is a separate operation."
