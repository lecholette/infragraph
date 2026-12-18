variable "hdrs" { type = list(string) }
resource "aws_wafv2_web_acl_logging_configuration" "l" {
  log_destination_configs = ["arn:aws:firehose:us-east-1:111122223333:deliverystream/aws-waf-logs-a"]
  resource_arn = "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/a/x"
  dynamic "redacted_fields" {
    for_each = var.hdrs
    content {
      single_header {
        name = redacted_fields.value
      }
    }
  }
}
