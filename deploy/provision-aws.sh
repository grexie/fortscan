#!/usr/bin/env bash
set -euo pipefail

# Idempotent AWS Provisioner for Fortscan (10 Clean DynamoDB Tables + S3 /sources + Scoped IAM + $15/mo Budget)
# Matches deploy/terraform/main.tf 1-for-1 (Phase 1A Free Tier: <= 25 total RCU / 25 total WCU).

REGION="${AWS_REGION:-eu-west-1}"
CHAIN_ID="${FORT_CHAIN_ID:-4314}"
PREFIX="${DYNAMODB_TABLE_PREFIX:-fortscan}"
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
BUCKET="${SOURCES_S3_BUCKET:-grexie-fortscan-sources-${ACCOUNT_ID}-${REGION}}"
IAM_USER="fortscan-solid-runtime"

echo "==> Provisioning Fortscan AWS resources in ${REGION} (Account ${ACCOUNT_ID}, Chain ${CHAIN_ID})"

create_simple_table() {
  local name="${PREFIX}_${CHAIN_ID}_$1"
  local pk="$2"
  local sk="$3"
  local rcu="$4"
  local wcu="$5"

  if aws dynamodb describe-table --table-name "$name" --region "$REGION" >/dev/null 2>&1; then
    echo "  ✓ Table $name already exists"
    return
  fi

  if [ -z "$sk" ]; then
    aws dynamodb create-table \
      --region "$REGION" \
      --table-name "$name" \
      --attribute-definitions "AttributeName=${pk},AttributeType=S" \
      --key-schema "AttributeName=${pk},KeyType=HASH" \
      --provisioned-throughput "ReadCapacityUnits=${rcu},WriteCapacityUnits=${wcu}" \
      --tags "Key=Project,Value=fortscan" "Key=ChainId,Value=${CHAIN_ID}" >/dev/null
  else
    aws dynamodb create-table \
      --region "$REGION" \
      --table-name "$name" \
      --attribute-definitions "AttributeName=${pk},AttributeType=S" "AttributeName=${sk},AttributeType=S" \
      --key-schema "AttributeName=${pk},KeyType=HASH" "AttributeName=${sk},KeyType=RANGE" \
      --provisioned-throughput "ReadCapacityUnits=${rcu},WriteCapacityUnits=${wcu}" \
      --tags "Key=Project,Value=fortscan" "Key=ChainId,Value=${CHAIN_ID}" >/dev/null
  fi
  echo "  + Created table $name (${rcu} RCU / ${wcu} WCU)"
}

# Total across all 10 tables + 1 GSI = 23 RCU / 23 WCU (strictly within AWS 25 RCU/WCU Free Tier!)
create_simple_table "contracts"        "address"          ""              2 2
create_simple_table "directory"        "category"         "deploy_rank"   2 2
create_simple_table "nft_items"        "contract_address" "token_id_hex"  2 2
create_simple_table "commitments"      "commitment"       ""              2 2
create_simple_table "nullifiers"       "nullifier"        ""              2 2
create_simple_table "contract_txs"     "contract_address" "tx_order"      3 3
create_simple_table "tag_activity"     "caller_tag"       "tx_order"      2 2
create_simple_table "verified_sources" "address"          ""              2 2
create_simple_table "meta"             "key"              ""              2 2

# Table 10: token_holders + sparse GSI `by_balance`
HOLDERS_TABLE="${PREFIX}_${CHAIN_ID}_token_holders"
if aws dynamodb describe-table --table-name "$HOLDERS_TABLE" --region "$REGION" >/dev/null 2>&1; then
  echo "  ✓ Table $HOLDERS_TABLE already exists"
else
  aws dynamodb create-table \
    --region "$REGION" \
    --table-name "$HOLDERS_TABLE" \
    --attribute-definitions \
      "AttributeName=contract_address,AttributeType=S" \
      "AttributeName=holder_tag32,AttributeType=S" \
      "AttributeName=balance_rank,AttributeType=S" \
    --key-schema \
      "AttributeName=contract_address,KeyType=HASH" \
      "AttributeName=holder_tag32,KeyType=RANGE" \
    --provisioned-throughput "ReadCapacityUnits=2,WriteCapacityUnits=2" \
    --global-secondary-indexes '[
      {
        "IndexName": "by_balance",
        "KeySchema": [
          {"AttributeName": "contract_address", "KeyType": "HASH"},
          {"AttributeName": "balance_rank", "KeyType": "RANGE"}
        ],
        "Projection": {"ProjectionType": "ALL"},
        "ProvisionedThroughput": {"ReadCapacityUnits": 2, "WriteCapacityUnits": 2}
      }
    ]' \
    --tags "Key=Project,Value=fortscan" "Key=ChainId,Value=${CHAIN_ID}" >/dev/null
  echo "  + Created table $HOLDERS_TABLE (with GSI by_balance)"
fi

# AWS-010: Enable TTL (`ttl_epoch_s`) on meta table (matches deploy/terraform/main.tf)
META_TABLE="${PREFIX}_${CHAIN_ID}_meta"
TTL_STATUS="$(aws dynamodb describe-time-to-live --table-name "$META_TABLE" --region "$REGION" --query 'TimeToLiveDescription.TimeToLiveStatus' --output text 2>/dev/null || true)"
if [ "$TTL_STATUS" != "ENABLED" ] && [ "$TTL_STATUS" != "ENABLING" ]; then
  aws dynamodb update-time-to-live \
    --region "$REGION" \
    --table-name "$META_TABLE" \
    --time-to-live-specification "Enabled=true,AttributeName=ttl_epoch_s" >/dev/null
  echo "  + Enabled ttl_epoch_s TTL on $META_TABLE"
else
  echo "  ✓ TTL ttl_epoch_s already enabled on $META_TABLE"
fi

echo "==> Ensuring S3 solid-storage bucket s3://${BUCKET}"
if ! aws s3api head-bucket --bucket "$BUCKET" --region "$REGION" 2>/dev/null; then
  aws s3api create-bucket \
    --bucket "$BUCKET" \
    --region "$REGION" \
    --create-bucket-configuration "LocationConstraint=${REGION}" >/dev/null
  echo "  + Created bucket s3://${BUCKET}"
else
  echo "  ✓ Bucket s3://${BUCKET} already exists"
fi

aws s3api put-public-access-block \
  --bucket "$BUCKET" \
  --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

aws s3api put-bucket-versioning \
  --bucket "$BUCKET" \
  --versioning-configuration "Status=Enabled"

aws s3api put-bucket-encryption \
  --bucket "$BUCKET" \
  --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"},"BucketKeyEnabled":true}]}'

aws s3api put-bucket-lifecycle-configuration \
  --bucket "$BUCKET" \
  --lifecycle-configuration '{"Rules":[{"ID":"expire-staged-deploy-intents-24h","Status":"Enabled","Filter":{"Prefix":"sources/deploy-intents/"},"Expiration":{"Days":1},"NoncurrentVersionExpiration":{"NoncurrentDays":1}}]}'

# FORTSCAN-017: Enforce TLS-only access to the S3 bucket (matches deploy/terraform/main.tf)
TLS_POLICY_JSON=$(cat <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyInsecureTransport",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::${BUCKET}",
        "arn:aws:s3:::${BUCKET}/*"
      ],
      "Condition": {
        "Bool": { "aws:SecureTransport": "false" }
      }
    }
  ]
}
EOF
)
aws s3api put-bucket-policy --bucket "$BUCKET" --policy "$TLS_POLICY_JSON"

echo "==> Ensuring scoped IAM user ${IAM_USER} (NOTE: prefer short-lived STS IAM Role from deploy/terraform/main.tf in production)"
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
aws iam put-user-policy --user-name "$IAM_USER" --policy-name "fortscan-runtime-scoped" --policy-document "$POLICY_JSON"
echo "  ✓ Attached least-privilege DynamoDB + S3 policy (chains 4314 & 4134) to ${IAM_USER}"

echo "==> Ensuring \$15/month AWS Budget guardrail"
aws budgets describe-budget --account-id "$ACCOUNT_ID" --budget-name "fortscan-monthly-guardrail" >/dev/null 2>&1 || \
aws budgets create-budget \
  --account-id "$ACCOUNT_ID" \
  --budget '{
    "BudgetName": "fortscan-monthly-guardrail",
    "BudgetLimit": {"Amount": "15", "Unit": "USD"},
    "TimeUnit": "MONTHLY",
    "BudgetType": "COST"
  }' \
  --notifications-with-subscribers '[{
    "Notification": {
      "NotificationType": "ACTUAL",
      "ComparisonOperator": "GREATER_THAN",
      "Threshold": 80,
      "ThresholdType": "PERCENTAGE"
    },
    "Subscribers": [{"SubscriptionType": "EMAIL", "Address": "tim@grexie.com"}]
  }]' >/dev/null 2>&1 || echo "  ! Budget creation skipped (already exists or permissions)"

echo "✓ AWS provisioning complete (10 tables + S3 ${BUCKET} + IAM ${IAM_USER})"
