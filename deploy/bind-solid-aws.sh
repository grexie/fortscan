#!/usr/bin/env bash
set -euo pipefail

# One-time setup helper to attach a least-privilege IAM policy for `fortscan-solid-runtime`
# (requires a direct IAM/admin AWS profile, since AWS STS GetSessionToken cannot call IAM APIs).
# NOTE (FORTSCAN-017): Prefer assuming the short-lived STS IAM Role (`fortscan-solid-runtime-role`
# provisioned by `deploy/terraform/main.tf`) over long-lived static IAM user access keys whenever
# your hosting runtime supports OIDC / STS role assumption.
#
# Grants strictly scoped permissions across BOTH Maranaia (4314) and Mainnet (4134):
# - DynamoDB GetItem/Query/BatchGetItem on fortscan_{4314,4134}_* + fortscan_api_keys
# - DynamoDB PutItem/UpdateItem on explicitly enumerated chain tables (never fortscan_api_keys)
# - DynamoDB DeleteItem strictly on fortscan_{4314,4134}_meta (atomic single-use auth consume)
# - S3 GetObject/ListBucket/PutObject/DeleteObject strictly under /sources/*

REGION="${AWS_REGION:-eu-west-1}"
PREFIX="${DYNAMODB_TABLE_PREFIX:-fortscan}"
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
BUCKET="${SOURCES_S3_BUCKET:-grexie-fortscan-sources-${ACCOUNT_ID}-${REGION}}"
IAM_USER="fortscan-solid-runtime"

aws iam create-user --user-name "$IAM_USER" >/dev/null 2>&1 || true

POLICY_JSON=$(cat <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DynamoDbScopedRead",
      "Effect": "Allow",
      "Action": ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:BatchGetItem"],
      "Resource": [
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4314_*",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4314_*/index/*",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4134_*",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4134_*/index/*",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_api_keys"
      ]
    },
    {
      "Sid": "DynamoDbScopedWrite",
      "Effect": "Allow",
      "Action": ["dynamodb:PutItem", "dynamodb:UpdateItem"],
      "Resource": [
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4314_verified_sources",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4314_contracts",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4314_directory",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4314_commitments",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4314_nullifiers",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4314_contract_txs",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4314_tag_activity",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4314_meta",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4134_verified_sources",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4134_contracts",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4134_directory",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4134_commitments",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4134_nullifiers",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4134_contract_txs",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4134_tag_activity",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4134_meta"
      ]
    },
    {
      "Sid": "DynamoDbMetaAtomicConsume",
      "Effect": "Allow",
      "Action": ["dynamodb:DeleteItem"],
      "Resource": [
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4314_meta",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4134_meta"
      ]
    },
    {
      "Sid": "S3SourcesReadAndPublish",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject"],
      "Resource": [
        "arn:aws:s3:::${BUCKET}",
        "arn:aws:s3:::${BUCKET}/sources/*"
      ]
    },
    {
      "Sid": "S3DeployIntentsDelete",
      "Effect": "Allow",
      "Action": ["s3:DeleteObject"],
      "Resource": [
        "arn:aws:s3:::${BUCKET}/sources/deploy-intents/*"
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
