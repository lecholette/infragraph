variable "p" { default = "aws" }
variable "a" {}
resource "aws_kms_key" "k" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid = "A", Effect = "Allow"
      Principal = { AWS = "arn:${var.p}:iam::${var.a}:root" }
      Action = "kms:*", Resource = "*"
    }]
  })
}
