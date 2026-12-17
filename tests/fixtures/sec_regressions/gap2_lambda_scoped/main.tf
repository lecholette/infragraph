resource "aws_lambda_permission" "service_account" {
  statement_id  = "AllowS3Account"
  action        = "lambda:InvokeFunction"
  function_name = "external-function"
  principal     = "s3.amazonaws.com"
  source_account = "123456789012"
}

resource "aws_lambda_permission" "service_arn" {
  statement_id  = "AllowEventsArn"
  action        = "lambda:InvokeFunction"
  function_name = "arn:aws:lambda:us-east-1:123456789012:function:external"
  principal     = "events.amazonaws.com"
  source_arn    = "arn:aws:events:us-east-1:123456789012:rule/my-rule"
}
