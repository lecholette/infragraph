locals {
  profiles = {
    red   = true
    green = false
  }
}

module "profile" {
  source   = "./modules/profile"
  for_each = local.profiles
  elevated = each.value
}

resource "aws_iam_policy" "profile" {
  for_each = local.profiles
  name     = "p8cfix-profile-${each.key}"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = module.profile[each.key].statement.actions
        Resource = module.profile[each.key].statement.resources
      }
    ]
  })
}

resource "aws_iam_role" "profile" {
  for_each = local.profiles
  name     = "p8cfix-role-${each.key}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "ec2.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "profile" {
  for_each   = local.profiles
  role       = aws_iam_role.profile[each.key].name
  policy_arn = aws_iam_policy.profile[each.key].arn
}
