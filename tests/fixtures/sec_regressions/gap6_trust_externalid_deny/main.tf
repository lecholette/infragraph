resource "aws_iam_role" "guarded" {
  name = "guarded"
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
        Principal = "*"
        Action    = "sts:AssumeRole"
        Condition = {
          StringNotEquals = {
            "sts:ExternalId" = "expected-external-id"
          }
        }
      }
    ]
  })
}

resource "aws_iam_role" "guarded_ifexists" {
  name = "guarded-ifexists"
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
        Principal = "*"
        Action    = "sts:*"
        Condition = {
          StringNotEqualsIfExists = {
            "sts:ExternalId" = "expected-external-id"
          }
        }
      }
    ]
  })
}
