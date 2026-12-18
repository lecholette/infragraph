provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = ["111111111111"]
}
resource "aws_iam_role" "ci" {
  name               = "ci"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Federated="arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"}, Action="sts:AssumeRoleWithWebIdentity", Condition={StringLike={"token.actions.githubusercontent.com:sub"="repo:acme/app:ref:refs/heads/main"}}}]})
}
resource "aws_iam_role_policy" "ci" {
  role   = aws_iam_role.ci.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="sts:AssumeRole", Resource="arn:aws:iam::111111111111:role/admin"}]})
}
resource "aws_iam_role" "admin" {
  name               = "admin"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111111111111:root"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy" "admin" {
  role   = aws_iam_role.admin.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="iam:*", Resource="*"}]})
}
