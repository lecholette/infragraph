variable "account_id" {}
resource "aws_kms_key" "fed" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid = "Odd", Effect = "Allow"
      Principal = { Federated = "arn:aws:iam::${var.account_id}:root" }
      Action = "kms:*", Resource = "*"
    }]
  })
}
