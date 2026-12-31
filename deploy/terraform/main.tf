terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  prefix     = "${var.table_prefix}_${var.chain_id}"
  # 10 clean purpose-built DynamoDB tables (Spec Section 3.1).
  # Phase 1A Free Tier stays strictly <= 25 total WCU & 25 total RCU across all 10 tables + 1 GSI.
  tables = {
    contracts        = { pk = "address", sk = null, rcu = 2, wcu = 2 }
    directory        = { pk = "category", sk = "deploy_rank", rcu = 2, wcu = 2 }
    nft_items        = { pk = "contract_address", sk = "token_id_hex", rcu = 2, wcu = 2 }
    commitments      = { pk = "commitment", sk = null, rcu = 2, wcu = 2 }
    nullifiers       = { pk = "nullifier", sk = null, rcu = 2, wcu = 2 }
    contract_txs     = { pk = "contract_address", sk = "tx_order", rcu = 3, wcu = 3 }
    tag_activity     = { pk = "caller_tag", sk = "tx_order", rcu = 2, wcu = 2 }
    verified_sources = { pk = "address", sk = null, rcu = 2, wcu = 2 }
    meta             = { pk = "key", sk = null, rcu = 2, wcu = 2 }
  }
  supported_chain_ids = [4314, 4134]
  runtime_write_tables = [
    "contracts",
    "directory",
    "verified_sources",
    "commitments",
    "nullifiers",
    "contract_txs",
    "tag_activity",
    "meta",
  ]
}

resource "aws_dynamodb_table" "simple" {
  for_each       = local.tables
  name           = "${local.prefix}_${each.key}"
  billing_mode   = var.billing_mode
  read_capacity  = var.billing_mode == "PROVISIONED" ? each.value.rcu : null
  write_capacity = var.billing_mode == "PROVISIONED" ? each.value.wcu : null
  hash_key       = each.value.pk
  range_key      = each.value.sk

  attribute {
    name = each.value.pk
    type = "S"
  }

  dynamic "attribute" {
    for_each = each.value.sk != null ? [each.value.sk] : []
    content {
      name = attribute.value
      type = "S"
    }
  }

  # AWS-010: Enable ttl_epoch_s TTL on meta table so single-use tombstones and expired DCR clients auto-expire
  dynamic "ttl" {
    for_each = each.key == "meta" ? [1] : []
    content {
      attribute_name = "ttl_epoch_s"
      enabled        = true
    }
  }

  point_in_time_recovery {
    enabled = true
  }

  deletion_protection_enabled = var.chain_id == 4134 ? true : var.enable_deletion_protection

  tags = {
    Project = "fortscan"
    ChainId = tostring(var.chain_id)
  }
}

# Table 10: token_holders with optional sparse GSI `by_balance` for ranked top-N holder pages
resource "aws_dynamodb_table" "token_holders" {
  name           = "${local.prefix}_token_holders"
  billing_mode   = var.billing_mode
  read_capacity  = var.billing_mode == "PROVISIONED" ? 2 : null
  write_capacity = var.billing_mode == "PROVISIONED" ? 2 : null
  hash_key       = "contract_address"
  range_key      = "holder_tag32"

  attribute {
    name = "contract_address"
    type = "S"
  }
  attribute {
    name = "holder_tag32"
    type = "S"
  }
  attribute {
    name = "balance_rank"
    type = "S"
  }

  global_secondary_index {
    name            = "by_balance"
    hash_key        = "contract_address"
    range_key       = "balance_rank"
    projection_type = "ALL"
    read_capacity   = var.billing_mode == "PROVISIONED" ? 2 : null
    write_capacity  = var.billing_mode == "PROVISIONED" ? 2 : null
  }

  point_in_time_recovery {
    enabled = true
  }

  deletion_protection_enabled = var.chain_id == 4134 ? true : var.enable_deletion_protection

  tags = {
    Project = "fortscan"
    ChainId = tostring(var.chain_id)
  }
}

# S3 solid-storage bucket for verified Forlica sources (/sources mount)
resource "aws_s3_bucket" "sources" {
  bucket = var.sources_bucket_name
  tags = {
    Project = "fortscan"
  }
}

resource "aws_s3_bucket_public_access_block" "sources" {
  bucket                  = aws_s3_bucket.sources.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# FORTSCAN-017: Enable S3 versioning for verified bundle tamper recovery
resource "aws_s3_bucket_versioning" "sources" {
  bucket = aws_s3_bucket.sources.id
  versioning_configuration {
    status = "Enabled"
  }
}

# FORTSCAN-017: Enable default server-side encryption (SSE-S3 / AES-256)
resource "aws_s3_bucket_server_side_encryption_configuration" "sources" {
  bucket = aws_s3_bucket.sources.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

# FORTSCAN-017: Enforce TLS-only access to the S3 bucket
resource "aws_s3_bucket_policy" "sources_tls_only" {
  bucket = aws_s3_bucket.sources.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.sources.arn, "${aws_s3_bucket.sources.arn}/*"]
        Condition = {
          Bool = { "aws:SecureTransport" = "false" }
        }
      }
    ]
  })
}

# FORTSCAN-014 & FORTSCAN-017: 1-day lifecycle expiration for staged deploy-intent artifacts
resource "aws_s3_bucket_lifecycle_configuration" "sources" {
  bucket = aws_s3_bucket.sources.id

  rule {
    id     = "expire-staged-deploy-intents-24h"
    status = "Enabled"

    filter {
      prefix = "sources/deploy-intents/"
    }

    expiration {
      days = 1
    }

    noncurrent_version_expiration {
      noncurrent_days = 1
    }
  }
}

# AWS-010 & FORTSCAN-017: Unified parameterized IAM Roles & Policies (never trusts :root;
# runtime intentionally omits Scan/BatchWriteItem/DeleteItem on indexed tables per FORTSCAN-001;
# s3:DeleteObject is scoped strictly to sources/deploy-intents/*).
data "aws_iam_policy_document" "fortscan_runtime_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type = "AWS"
      identifiers = (
        length(var.runtime_trusted_principal_arns) > 0
        ? var.runtime_trusted_principal_arns
        : ["arn:aws:iam::${local.account_id}:role/${var.solid_runtime_caller_role_name}"]
      )
    }
  }
}

resource "aws_iam_role" "fortscan_runtime" {
  name               = "fortscan-solid-runtime-role"
  assume_role_policy = data.aws_iam_policy_document.fortscan_runtime_assume.json
  tags = {
    Project = "fortscan"
  }
}

resource "aws_iam_role_policy" "fortscan_runtime" {
  name = "fortscan-runtime-scoped-policy"
  role = aws_iam_role.fortscan_runtime.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DynamoDbScopedRead"
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:BatchGetItem"]
        Resource = flatten([
          for cid in local.supported_chain_ids : [
            "arn:aws:dynamodb:${var.aws_region}:${local.account_id}:table/${var.table_prefix}_${cid}_*",
            "arn:aws:dynamodb:${var.aws_region}:${local.account_id}:table/${var.table_prefix}_${cid}_*/index/*"
          ]
        ])
      },
      {
        Sid    = "DynamoDbApiKeysRead"
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:BatchGetItem"]
        Resource = [
          "arn:aws:dynamodb:${var.aws_region}:${local.account_id}:table/${var.table_prefix}_api_keys"
        ]
      },
      {
        Sid    = "DynamoDbScopedWrite"
        Effect = "Allow"
        Action = ["dynamodb:PutItem", "dynamodb:UpdateItem"]
        Resource = flatten([
          for cid in local.supported_chain_ids : [
            for suffix in local.runtime_write_tables :
            "arn:aws:dynamodb:${var.aws_region}:${local.account_id}:table/${var.table_prefix}_${cid}_${suffix}"
          ]
        ])
      },
      {
        Sid    = "DynamoDbMetaAtomicConsume"
        Effect = "Allow"
        Action = ["dynamodb:DeleteItem"]
        Resource = [
          for cid in local.supported_chain_ids :
          "arn:aws:dynamodb:${var.aws_region}:${local.account_id}:table/${var.table_prefix}_${cid}_meta"
        ]
      },
      {
        Sid      = "S3SourcesReadAndPublish"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]
        Resource = [aws_s3_bucket.sources.arn, "${aws_s3_bucket.sources.arn}/sources/*"]
      },
      {
        Sid      = "S3DeployIntentsDelete"
        Effect   = "Allow"
        Action   = ["s3:DeleteObject"]
        Resource = ["${aws_s3_bucket.sources.arn}/sources/deploy-intents/*"]
      }
    ]
  })
}

resource "aws_iam_role" "fortscan_index_worker" {
  name = "fortscan-index-worker-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = {
    Project = "fortscan"
  }
}

resource "aws_iam_role_policy" "fortscan_index_worker" {
  name = "fortscan-index-worker-scoped-policy"
  role = aws_iam_role.fortscan_index_worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "FortscanIndexWorkerDynamoDbScoped"
      Effect = "Allow"
      Action = [
        "dynamodb:BatchWriteItem",
        "dynamodb:DeleteItem",
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:Query",
        "dynamodb:Scan",
        "dynamodb:UpdateItem",
      ]
      Resource = flatten([
        for cid in local.supported_chain_ids : [
          "arn:aws:dynamodb:${var.aws_region}:${local.account_id}:table/${var.table_prefix}_${cid}_*",
          "arn:aws:dynamodb:${var.aws_region}:${local.account_id}:table/${var.table_prefix}_${cid}_*/index/*",
        ]
      ])
    }]
  })
}

resource "aws_iam_role" "fortscan_verifier" {
  name = "fortscan-verifier-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = {
    Project = "fortscan"
  }
}

resource "aws_iam_role_policy" "fortscan_verifier" {
  name = "fortscan-verifier-scoped-policy"
  role = aws_iam_role.fortscan_verifier.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "FortscanVerifierDynamoDbScoped"
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"]
        Resource = flatten([
          for cid in local.supported_chain_ids : [
            "arn:aws:dynamodb:${var.aws_region}:${local.account_id}:table/${var.table_prefix}_${cid}_contracts",
            "arn:aws:dynamodb:${var.aws_region}:${local.account_id}:table/${var.table_prefix}_${cid}_directory",
            "arn:aws:dynamodb:${var.aws_region}:${local.account_id}:table/${var.table_prefix}_${cid}_verified_sources",
          ]
        ])
      },
      {
        Sid      = "FortscanVerifierSourcesS3ReadPublish"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = "${aws_s3_bucket.sources.arn}/sources/*"
      },
      {
        Sid      = "FortscanVerifierDeployIntentsDelete"
        Effect   = "Allow"
        Action   = ["s3:DeleteObject"]
        Resource = "${aws_s3_bucket.sources.arn}/sources/deploy-intents/*"
      }
    ]
  })
}

# Cost Guardrail: $15/month AWS Budget alert on fortscan_* tables
resource "aws_budgets_budget" "fortscan_monthly" {
  name         = "fortscan-monthly-guardrail"
  budget_type  = "COST"
  limit_amount = "15"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.budget_email]
  }
}
