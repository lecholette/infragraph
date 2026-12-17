locals {
  profiles = {
    zgreen = false
    red   = true
  }
}
module "profile" {
  for_each = local.profiles
  source   = "./modules/outer"
  elevated = each.value
}
resource "aws_iam_policy" "profile" {
  for_each = local.profiles
  name     = "p-${each.key}"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = module.profile[each.key].actions
      Resource = "*"
    }]
  })
}
