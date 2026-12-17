resource "aws_iam_user" "alice" {
  name = "alice"
}

resource "aws_iam_group" "devs" {
  name = "devs"
}

resource "aws_iam_user_policy" "scoped" {
  name = "scoped"
  user = aws_iam_user.alice.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "arn:aws:s3:::example-bucket/*"
      }
    ]
  })
}

resource "aws_iam_group_policy" "scoped_passrole" {
  name  = "scoped_passrole"
  group = aws_iam_group.devs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = "arn:aws:iam::123456789012:role/app-role"
      }
    ]
  })
}

resource "aws_iam_policy" "scoped_attached" {
  name = "scoped_attached"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = "arn:aws:s3:::example-bucket"
      }
    ]
  })
}

resource "aws_iam_user_policy_attachment" "user_attach" {
  user       = aws_iam_user.alice.name
  policy_arn = aws_iam_policy.scoped_attached.arn
}

resource "aws_iam_group_policy_attachment" "group_attach" {
  group      = aws_iam_group.devs.name
  policy_arn = aws_iam_policy.scoped_attached.arn
}
