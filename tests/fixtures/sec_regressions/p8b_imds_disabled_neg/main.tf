variable "token_mode" {
  type = string
}

resource "aws_instance" "default" {
  ami           = "ami-p8b"
  instance_type = "t3.micro"
}

resource "aws_instance" "optional" {
  ami           = "ami-p8b"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }
}

resource "aws_instance" "unknown_tokens" {
  ami           = "ami-p8b"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = var.token_mode
  }
}

resource "aws_launch_template" "tpl_enabled" {
  name_prefix   = "p8b-neg-"
  image_id      = "ami-p8b"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }
}

resource "aws_instance" "via_template" {
  ami           = "ami-p8b"
  instance_type = "t3.micro"

  launch_template {
    id      = aws_launch_template.tpl_enabled.id
    version = "$Latest"
  }
}
