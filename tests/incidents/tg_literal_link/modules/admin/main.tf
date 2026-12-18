variable "trusted" {}
resource "aws_iam_role" "admin" {
  name = "prod-admin"
  assume_role_policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Allow",Principal={AWS=var.trusted},Action="sts:AssumeRole"}]})
  managed_policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]
}
