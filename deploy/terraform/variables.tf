variable "aws_region" {
  type        = string
  default     = "eu-west-1"
  description = "AWS region co-located with Solid Hosted (eu-west-1)."
}

variable "chain_id" {
  type        = number
  default     = 4314
  description = "Fortitude Chain ID (4314 = Maranaia Testnet, 4134 = Mainnet)."
}

variable "table_prefix" {
  type        = string
  default     = "fortscan"
}

variable "billing_mode" {
  type        = string
  default     = "PROVISIONED"
  description = "PROVISIONED (Free Tier <= 25 RCU/WCU) for Phase 1A testnet; PAY_PER_REQUEST for Phase 1B/2."
}

variable "sources_bucket_name" {
  type        = string
  description = "S3 bucket name for solid-storage /sources verified Forlica bundles."
}

variable "budget_email" {
  type        = string
  default     = "tim@grexie.com"
}

variable "runtime_trusted_principal_arns" {
  type        = list(string)
  default     = null
  description = "Optional list of IAM/OIDC principal ARNs permitted to assume fortscan-solid-runtime-role via STS."
}
