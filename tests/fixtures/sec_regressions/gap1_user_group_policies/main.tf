resource "aws_iam_user" "alice" {
  name = "alice"
}

resource "aws_iam_group" "devs" {
  name = "devs"
}

resource "aws_iam_user_policy" "admin" {
  name = "admin"
  user = aws_iam_user.alice.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_group_policy" "passrole" {
  name  = "passrole"
  group = aws_iam_group.devs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_policy" "attached_admin" {
  name = "attached_admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_user_policy_attachment" "user_attach" {
  user       = aws_iam_user.alice.name
  policy_arn = aws_iam_policy.attached_admin.arn
}

resource "aws_iam_group_policy_attachment" "group_attach" {
  group      = aws_iam_group.devs.name
  policy_arn = aws_iam_policy.attached_admin.arn
}
