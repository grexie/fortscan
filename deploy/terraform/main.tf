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

locals {
  prefix = "${var.table_prefix}_${var.chain_id}"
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

  tags = {
    Project = "fortscan"
    ChainId = tostring(var.chain_id)
  }
}

# Table 3: token_holders with optional sparse GSI `by_balance` for ranked top-N holder pages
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

# Scoped runtime IAM user for Fortscan Solid Hosted app (read-only DynamoDB + /sources S3)
resource "aws_iam_user" "fortscan_runtime" {
  name = "fortscan-solid-runtime"
}

resource "aws_iam_user_policy" "fortscan_runtime" {
  name = "fortscan-runtime-scoped-policy"
  user = aws_iam_user.fortscan_runtime.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:BatchGetItem"]
        Resource = [
          "arn:aws:dynamodb:${var.aws_region}:*:table/${var.table_prefix}_*",
          "arn:aws:dynamodb:${var.aws_region}:*:table/${var.table_prefix}_*/index/*"
        ]
      },
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:ListBucket"]
        Resource = [aws_s3_bucket.sources.arn, "${aws_s3_bucket.sources.arn}/*"]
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
