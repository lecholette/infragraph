resource "aws_s3_bucket" "no_cond" {
  bucket = "no-cond-bucket"
}

resource "aws_s3_bucket_policy" "no_cond" {
  bucket = aws_s3_bucket.no_cond.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "cloudfront.amazonaws.com" }
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.no_cond.arn}/*"
      }
    ]
  })
}

resource "aws_s3_bucket" "wildcard_source" {
  bucket = "wildcard-source-bucket"
}

resource "aws_s3_bucket_policy" "wildcard_source" {
  bucket = aws_s3_bucket.wildcard_source.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "cloudfront.amazonaws.com" }
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.wildcard_source.arn}/*"
        Condition = {
          StringEquals = {
            "aws:SourceArn" = "arn:aws:cloudfront::*:distribution/*"
          }
        }
      }
    ]
  })
}
