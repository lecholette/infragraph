variable "other" {}
resource "aws_kms_key" "bare" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid = "Admins", Effect = "Allow"
      Principal = { AWS = var.other }
      Action = "kms:*", Resource = "*"
    }]
  })
}
