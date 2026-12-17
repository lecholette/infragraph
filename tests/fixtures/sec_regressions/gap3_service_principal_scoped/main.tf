resource "aws_s3_bucket" "account_scoped" {
  bucket = "account-scoped-bucket"
}

resource "aws_s3_bucket_policy" "account_scoped" {
  bucket = aws_s3_bucket.account_scoped.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "cloudfront.amazonaws.com" }
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.account_scoped.arn}/*"
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = "123456789012"
          }
        }
      }
    ]
  })
}

resource "aws_s3_bucket" "arn_scoped" {
  bucket = "arn-scoped-bucket"
}

resource "aws_s3_bucket_policy" "arn_scoped" {
  bucket = aws_s3_bucket.arn_scoped.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "cloudfront.amazonaws.com" }
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.arn_scoped.arn}/*"
        Condition = {
          ArnLike = {
            "aws:SourceArn" = "arn:aws:cloudfront::123456789012:distribution/EDFDVBD6EXAMPLE"
          }
        }
      }
    ]
  })
}
