variable "role_arn" {}
resource "aws_lambda_function" "f" {
  function_name = "f"
  role = var.role_arn
  handler = "x.y"
  runtime = "python3.12"
  filename = "x.zip"
}
