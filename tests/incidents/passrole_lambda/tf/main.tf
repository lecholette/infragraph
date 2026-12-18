provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = ["123456789012"]
}
resource "aws_iam_role" "a" {
  name               = "a"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="lambda.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy" "p" {
  role   = aws_iam_role.a.id
  policy = jsonencode({Version="2012-10-17", Statement=[
    {Effect="Allow", Action="iam:PassRole", Resource="*"},
    {Effect="Allow", Action="lambda:CreateFunction", Resource="*"}]})
}
