provider "aws" {
  alias = "other"

  assume_role {
    role_arn = "arn:aws:iam::222222222222:role/other"
  }
}

data "aws_iam_role" "ext" {
  provider = aws.other
  name     = "external-role"
}

resource "aws_s3_bucket" "b" {
  bucket = "p8d-r1"
}

resource "aws_s3_bucket_policy" "p" {
  bucket = aws_s3_bucket.b.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.b.arn}/*"
        Condition = {
          StringEquals = {
            "aws:PrincipalArn" = data.aws_iam_role.ext.arn
          }
        }
      }
    ]
  })
}
