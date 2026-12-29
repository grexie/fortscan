output "dynamodb_tables" {
  value = concat(
    [for t in aws_dynamodb_table.simple : t.name],
    [aws_dynamodb_table.token_holders.name]
  )
}

output "sources_bucket" {
  value = aws_s3_bucket.sources.bucket
}

output "runtime_iam_role_arn" {
  value = aws_iam_role.fortscan_runtime.arn
}
