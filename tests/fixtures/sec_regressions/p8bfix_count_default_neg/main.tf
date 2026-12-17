variable "enabled" {
  type    = bool
  default = false
}

resource "aws_iam_role" "trusting" {
  count = var.enabled ? 1 : 0
  name  = "p8bfix-count-default"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}
