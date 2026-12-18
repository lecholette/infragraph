provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = ["111122223333"]
}
resource "aws_iam_role" "a" {
  name               = "a"
  assume_role_policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Service="lambda.amazonaws.com"}, Action="sts:AssumeRole"}]})
}
resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role          = aws_iam_role.a.arn
  handler       = "x.y"
  runtime       = "python3.12"
  filename      = "x.zip"
}
resource "aws_secretsmanager_secret" "db" {
  name = "prod/db"
}
resource "aws_iam_role_policy" "p" {
  role   = aws_iam_role.a.id
  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action=["secretsmanager:GetSecretValue"], Resource="*"}]})
}
