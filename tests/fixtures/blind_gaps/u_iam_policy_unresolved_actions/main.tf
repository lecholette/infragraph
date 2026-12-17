variable "raw_actions" {
  type = list(string)
}

locals {
  archive_actions = var.raw_actions
}

resource "aws_iam_role" "worker" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_policy" "archive" {
  name = "archive"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = local.archive_actions
      Resource = "*"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "archive" {
  role       = aws_iam_role.worker.name
  policy_arn = aws_iam_policy.archive.arn
}
