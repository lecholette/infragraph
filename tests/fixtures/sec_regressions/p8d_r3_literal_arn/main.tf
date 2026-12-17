data "aws_caller_identity" "me" {}

resource "aws_s3_bucket" "b" {
  bucket = "p8d-r3"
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
            "aws:PrincipalArn" = "arn:aws:iam::222222222222:role/AccountArn(data.aws_caller_identity.me)"
          }
        }
      }
    ]
  })
}
