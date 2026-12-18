variable "name" {}
variable "target_arn" {}
resource "aws_iam_role" "r" {
  name = var.name
  assume_role_policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Allow",Principal={Service="lambda.amazonaws.com"},Action="sts:AssumeRole"}]})
}
resource "aws_iam_role_policy" "p" {
  role = aws_iam_role.r.id
  policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Allow",Action="sts:AssumeRole",Resource=var.target_arn}]})
}
output "role_arn" { value = aws_iam_role.r.arn }
output "role_name" { value = aws_iam_role.r.name }
