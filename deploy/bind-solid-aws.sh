#!/usr/bin/env bash
set -euo pipefail

# One-time setup helper to attach a least-privilege IAM policy for `fortscan-solid-runtime`
# (requires a direct IAM/admin AWS profile, since AWS STS GetSessionToken cannot call IAM APIs).
# NOTE (FORTSCAN-017): Prefer assuming the short-lived STS IAM Role (`fortscan-solid-runtime-role`
# provisioned by `deploy/terraform/main.tf`) over long-lived static IAM user access keys whenever
# your hosting runtime supports OIDC / STS role assumption.
#
# Grants strictly scoped permissions matching deploy/iam/fortscan-solid-runtime-policy.json (CAN-008):
# - DynamoDB GetItem/Query/BatchGetItem on fortscan_* & fortscan_*/index/*
# - DynamoDB PutItem on fortscan_*_{verified_sources,contracts,directory}
# - DynamoDB PutItem on fortscan_{4314,4134}_meta strictly for single-use tombstone LeadingKeys
# - S3 GetObject/ListBucket/PutObject strictly under /sources/* (no s3:DeleteObject)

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
      "Sid": "FortscanRuntimeReadTables",
      "Effect": "Allow",
      "Action": [
        "dynamodb:GetItem",
        "dynamodb:Query",
        "dynamodb:BatchGetItem"
      ],
      "Resource": [
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_*",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_*/index/*"
      ]
    },
    {
      "Sid": "FortscanRuntimeVerifyWrite",
      "Effect": "Allow",
      "Action": [
        "dynamodb:PutItem"
      ],
      "Resource": [
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_*_verified_sources",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_*_contracts",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_*_directory"
      ]
    },
    {
      "Sid": "FortscanRuntimeSingleUseTombstones",
      "Effect": "Allow",
      "Action": [
        "dynamodb:PutItem"
      ],
      "Resource": [
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4314_meta",
        "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${PREFIX}_4134_meta"
      ],
      "Condition": {
        "ForAllValues:StringLike": {
          "dynamodb:LeadingKeys": [
            "USED_CH#*",
            "USED_STEPUP#*",
            "USED_CODE#*"
          ]
        }
      }
    },
    {
      "Sid": "FortscanRuntimeSourcesS3",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:ListBucket",
        "s3:PutObject"
      ],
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
