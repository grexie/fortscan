#!/usr/bin/env bash
set -euo pipefail

# One-time setup helper to mint a least-privilege IAM access key for `fortscan-solid-runtime`
# (requires a direct IAM/admin AWS profile, since AWS STS GetSessionToken cannot call IAM APIs).
# Grants:
# - DynamoDB GetItem/Query/BatchGetItem on fortscan_* (including fortscan_api_keys)
# - DynamoDB PutItem on fortscan_*_{verified_sources,contracts,directory} (for authenticated POST /api/v1/verify)
# - S3 GetObject/ListBucket/PutObject on the /sources bucket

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
      "Action": ["dynamodb:PutItem"],
      "Resource": [
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/fortscan_*_verified_sources",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/fortscan_*_contracts",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/fortscan_*_directory"
      ]
    },
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject"],
      "Resource": [
        "arn:aws:s3:::${BUCKET}",
        "arn:aws:s3:::${BUCKET}/sources/*"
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

echo "✓ Updated scoped runtime policy on ${IAM_USER}."
