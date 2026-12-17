resource "aws_iam_policy" "boundary" {
  name = "p8c-item3-boundary"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "arn:aws:s3:::p8c-item3-pos/*"
      }
    ]
  })
}

module "child" {
  source        = "./modules/child"
  boundary_arn  = aws_iam_policy.boundary.arn
}
