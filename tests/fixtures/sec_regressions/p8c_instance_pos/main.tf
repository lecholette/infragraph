resource "aws_iam_role" "r" {
  for_each = {
    match = "arn:aws:iam::999999999999:root"
    other = "arn:aws:iam::888888888888:root"
  }
  name = "p8c-instance-${each.key}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::999999999999:root" }
        Action    = "sts:AssumeRole"
      },
      {
        Effect    = "Deny"
        Principal = { AWS = each.value }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}
