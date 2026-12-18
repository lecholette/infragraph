variable "enc" { type = list(string) }
resource "aws_s3_bucket" "d" {
  bucket = "d"
  dynamic "server_side_encryption_configuration" {
    for_each = var.enc
    content {
      rule { apply_server_side_encryption_by_default { sse_algorithm = server_side_encryption_configuration.value } }
    }
  }
}
resource "aws_s3_bucket" "e" {
  bucket = "e"
  server_side_encryption_configuration {
    rule { apply_server_side_encryption_by_default { kms_master_key_id = "k" } }
  }
}
resource "aws_wafv2_web_acl_logging_configuration" "l2" {
  log_destination_configs = [var.dest]
  resource_arn = "arn:aws:wafv2:us-east-1:111111111111:regional/webacl/x/y"
  dynamic "redacted_fields" {
    for_each = var.hdrs
    content { single_header { name = redacted_fields.value } }
  }
}
variable "dest" {}
variable "hdrs" {}
