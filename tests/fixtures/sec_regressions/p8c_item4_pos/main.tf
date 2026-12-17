module "child" {
  source = "./modules/child"
}

resource "aws_s3_bucket" "lake" {
  bucket = "p8c-item4-pos"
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
        Resource  = "arn:aws:s3:::p8c-item4-pos/*"
        Condition = {
          ArnEquals = {
            "aws:PrincipalArn" = [
              module.child.role_arn,
              "arn:aws:iam::123456789012:role/other"
            ]
          }
        }
      }
    ]
  })
}
