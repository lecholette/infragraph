variable "acct" {}

locals {
  acct = format("%012d", 999999999999)
}

resource "aws_iam_role" "resolved_ok" {
  name = "resolved_ok"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.acct}:role/Partner" }
        Action    = "sts:AssumeRole"
        Condition = { StringEquals = { "sts:ExternalId" = "abc123" } }
      }
    ]
  })
}

resource "aws_iam_role" "unknown_with_condition" {
  name = "unknown_with_condition"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${var.acct}:role/Partner" }
        Action    = "sts:AssumeRole"
        Condition = { StringEquals = { "sts:ExternalId" = "abc123" } }
      }
    ]
  })
}

resource "aws_iam_role" "unknown_no_condition" {
  name = "unknown_no_condition"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${var.acct}:role/Partner" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}
