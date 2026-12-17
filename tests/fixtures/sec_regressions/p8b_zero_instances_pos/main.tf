variable "enabled" {
  type    = bool
  default = false
}

resource "aws_s3_bucket" "disabled" {
  count  = 0
  bucket = "p8b-disabled"
}

resource "aws_s3_bucket" "conditional" {
  count  = var.enabled ? 1 : 0
  bucket = "p8b-conditional"
}

resource "aws_s3_bucket" "empty_map" {
  for_each = {}
  bucket   = "p8b-empty-map-${each.key}"
}

resource "aws_s3_bucket" "empty_set" {
  for_each = toset([])
  bucket   = "p8b-empty-set-${each.key}"
}

resource "aws_iam_role" "zero_trust" {
  count = 0
  name  = "p8b-zero-trust"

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

resource "aws_iam_role_policy" "zero_admin" {
  count = 0
  name  = "p8b-zero-admin"
  role  = "p8b-role"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

resource "aws_security_group" "web" {
  name   = "p8b-zero-instances-web"
  vpc_id = "vpc-p8b"
}

resource "aws_vpc_security_group_ingress_rule" "open_zero" {
  count             = 0
  security_group_id = aws_security_group.web.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_instance" "web" {
  ami                         = "ami-p8b"
  instance_type               = "t3.micro"
  vpc_security_group_ids      = [aws_security_group.web.id]
  associate_public_ip_address = true

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
}

resource "aws_lambda_function" "fn" {
  function_name = "p8b-fn"
  role          = "arn:aws:iam::123456789012:role/p8b"
  handler       = "index.handler"
  runtime       = "python3.12"
  filename      = "fn.zip"
}

resource "aws_lambda_permission" "public_zero" {
  count         = 0
  statement_id  = "AllowPublic"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn.function_name
  principal     = "*"
}
