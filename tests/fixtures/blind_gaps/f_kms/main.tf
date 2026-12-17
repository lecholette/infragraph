resource "aws_kms_key" "public" {
  description = "public key policy"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "kms:Encrypt"
        Resource  = "*"
      }
    ]
  })
}

resource "aws_kms_key" "restricted" {
  description = "restricted key policy"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "kms:Encrypt"
        Resource  = "*"
        Condition = {
          StringEquals = {
            "aws:PrincipalOrgID" = "o-1234567890"
          }
        }
      }
    ]
  })
}
