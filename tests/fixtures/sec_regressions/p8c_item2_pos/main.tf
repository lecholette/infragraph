resource "aws_iam_role" "admin" {
  name = "p8c-item2-admin"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_s3_bucket" "lake" {
  bucket = "p8c-item2-pos"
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
        Resource  = "arn:aws:s3:::p8c-item2-pos/*"
      },
      {
        Effect       = "Deny"
        NotPrincipal = { AWS = [aws_iam_role.admin.arn] }
        Action       = "s3:GetObject"
        Resource     = "arn:aws:s3:::p8c-item2-pos/*"
      }
    ]
  })
}
