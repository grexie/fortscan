#!/usr/bin/env bash
set -euo pipefail

# One-time setup helper to mint a least-privilege IAM access key for `fortscan-solid-runtime`
# (requires a direct IAM/admin AWS profile, since AWS STS GetSessionToken cannot call IAM APIs)
# and prints the Solid Hosted MCP calls to bind write-only secrets + /sources S3 VFS mount.

REGION="${AWS_REGION:-eu-west-1}"
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
BUCKET="${SOURCES_S3_BUCKET:-grexie-fortscan-sources-${ACCOUNT_ID}-${REGION}}"
IAM_USER="fortscan-solid-runtime"

aws iam create-user --user-name "$IAM_USER" >/dev/null 2>&1 || true

POLICY_JSON=$(cat <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:BatchGetItem"],
      "Resource": [
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/fortscan_*",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/fortscan_*/index/*"
      ]
    },
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:ListBucket"],
      "Resource": [
        "arn:aws:s3:::${BUCKET}",
        "arn:aws:s3:::${BUCKET}/*"
      ]
    }
  ]
}
EOF
)

aws iam put-user-policy \
  --user-name "$IAM_USER" \
  --policy-name "fortscan-runtime-scoped" \
  --policy-document "$POLICY_JSON"

echo "✓ Scoped policy attached to ${IAM_USER}. Creating access key..."
aws iam create-access-key --user-name "$IAM_USER" --output json
echo ""
echo "Bind the returned AccessKeyId & SecretAccessKey into Solid Hosted app app_fortscan_68ac1348:"
echo "  1. solid_hosted_set_app_env(app_id='app_fortscan_68ac1348', key='AWS_ACCESS_KEY_ID', value='<KEY>', secret=true)"
echo "  2. solid_hosted_set_app_env(app_id='app_fortscan_68ac1348', key='AWS_SECRET_ACCESS_KEY', value='<SECRET>', secret=true)"
echo "  3. solid_hosted_mount_storage(app_id='app_fortscan_68ac1348', bucket='${BUCKET}', region='${REGION}', prefix='sources', mount_path='/sources', readonly=true, access_key_id='<KEY>', secret_access_key='<SECRET>')"
