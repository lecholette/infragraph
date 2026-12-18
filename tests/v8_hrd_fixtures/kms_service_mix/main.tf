variable "a" {}
resource "aws_kms_key" "k" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid = "A", Effect = "Allow"
      Principal = { AWS = "arn:aws:iam::${var.a}:root", Service = "logs.amazonaws.com" }
      Action = "kms:*", Resource = "*"
    }]
  })
}
