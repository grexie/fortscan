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
  default     = []
  description = "Explicit IAM role/OIDC principal ARNs permitted to assume fortscan-solid-runtime-role via STS (never :root)."

  validation {
    condition = alltrue([
      for arn in var.runtime_trusted_principal_arns :
      length(trimspace(arn)) > 0 && !endswith(trimspace(arn), ":root") && trimspace(arn) != "*"
    ])
    error_message = "runtime_trusted_principal_arns must never contain account :root or wildcard * principals (AWS-010)."
  }
}

variable "solid_runtime_caller_role_name" {
  type        = string
  default     = "solid-hosted-daemon-task-role"
  description = "Default least-privilege IAM role name allowed to assume fortscan-solid-runtime-role when runtime_trusted_principal_arns is empty."

  validation {
    condition     = !endswith(trimspace(var.solid_runtime_caller_role_name), ":root") && trimspace(var.solid_runtime_caller_role_name) != "*"
    error_message = "solid_runtime_caller_role_name must reference a specific role name, never :root or *."
  }
}

variable "enable_deletion_protection" {
  type        = bool
  default     = false
  description = "Enable DynamoDB deletion protection (always forced true on chain_id 4134)."
}
