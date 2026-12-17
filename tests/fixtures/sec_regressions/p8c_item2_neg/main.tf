resource "aws_s3_bucket" "lake" {
  bucket = "p8c-item2-neg"
}

resource "aws_s3_bucket_policy" "lake" {
  bucket = aws_s3_bucket.lake.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "arn:aws:s3:::p8c-item2-neg/*"
      },
      {
        Effect       = "Deny"
        NotPrincipal = { AWS = ["arn:aws:iam::999999999999:root"] }
        Action       = "s3:GetObject"
        Resource     = "arn:aws:s3:::p8c-item2-neg/*"
      }
    ]
  })
}
