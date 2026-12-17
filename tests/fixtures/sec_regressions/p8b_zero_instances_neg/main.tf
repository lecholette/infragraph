variable "unknown_count" {
  type = number
}

variable "unknown_rules" {
  type = map(list(string))
}

resource "aws_s3_bucket" "unknown_count" {
  count  = var.unknown_count
  bucket = "p8b-unknown-count"
}

resource "aws_security_group" "web" {
  name = "p8b-unknown-rules"

  dynamic "ingress" {
    for_each = var.unknown_rules
    content {
      from_port   = 443
      to_port     = 443
      protocol    = "tcp"
      cidr_blocks = ingress.value
    }
  }
}

resource "aws_instance" "web" {
  ami                    = "ami-p8b"
  instance_type          = "t3.micro"
  vpc_security_group_ids = [aws_security_group.web.id]

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
}

resource "aws_lambda_permission" "unknown" {
  count         = var.unknown_count
  statement_id  = "AllowPublic"
  action        = "lambda:InvokeFunction"
  function_name = "p8b-fn"
  principal     = "*"
}

resource "aws_iam_role" "unknown" {
  count = var.unknown_count
  name  = "p8b-unknown-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::999999999999:root" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}
