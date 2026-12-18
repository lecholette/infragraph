variable "account_id" {}
resource "aws_kms_key" "unres" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid = "Admins", Effect = "Allow"
      Principal = { AWS = "arn:aws:iam::${var.account_id}:root" }
      Action = "kms:*", Resource = "*"
      Condition = { StringLike = { "aws:PrincipalArn" = "arn:aws:iam::${var.account_id}:role/kms-admin-*" } }
    }]
  })
}
resource "aws_kms_key" "star" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid = "Use", Effect = "Allow"
      Principal = { AWS = "*" }
      Action = ["kms:Decrypt","kms:Encrypt"], Resource = "*"
      Condition = {
        StringEquals = { "aws:PrincipalAccount" = "111122223333" }
        StringLike = { "aws:PrincipalArn" = "arn:aws:iam::111122223333:role/app-*" }
      }
    }]
  })
}
