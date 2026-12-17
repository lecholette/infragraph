resource "aws_lambda_permission" "public_star" {
  statement_id  = "AllowPublic"
  action        = "lambda:InvokeFunction"
  function_name = "arn:aws:lambda:us-east-1:123456789012:function:external"
  principal     = "*"
}

resource "aws_lambda_permission" "service_open" {
  statement_id  = "AllowS3"
  action        = "lambda:InvokeFunction"
  function_name = "external-function"
  principal     = "s3.amazonaws.com"
}
