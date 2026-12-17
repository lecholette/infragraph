variable "tok" {}

resource "aws_instance" "in" {
  metadata_options {
    http_tokens = var.tok
  }
}
