resource "aws_wafv2_web_acl" "a" {
  name = "a"
  scope = "REGIONAL"
  default_action { allow {} }
  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name = "a"
    sampled_requests_enabled = true
  }
}
resource "aws_wafv2_web_acl_logging_configuration" "l" {
  log_destination_configs = ["arn:aws:firehose:us-east-1:111122223333:deliverystream/aws-waf-logs-a"]
  resource_arn = aws_wafv2_web_acl.a.arn
  redacted_fields {
    single_header {
      name = "Authorization"
    }
  }
  redacted_fields {
    single_header {
      name = "cookie"
    }
  }
}
