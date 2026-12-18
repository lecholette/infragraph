variable "account_id" {}
variable "other" {}
resource "aws_kms_key" "mixed" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid = "Admins", Effect = "Allow"
      Principal = { AWS = ["arn:aws:iam::${var.account_id}:root", var.other] }
      Action = "kms:*", Resource = "*"
    }]
  })
}
