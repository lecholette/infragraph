resource "aws_instance" "own_disabled" {
  ami           = "ami-p8d"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint = "disabled"
    http_tokens   = "optional"
  }
}

resource "aws_launch_template" "tpl_disabled" {
  name_prefix   = "p8d-"
  image_id      = "ami-p8d"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint = "disabled"
    http_tokens   = "optional"
  }
}

resource "aws_instance" "via_template" {
  ami           = "ami-p8d"
  instance_type = "t3.micro"

  launch_template {
    id      = aws_launch_template.tpl_disabled.id
    version = "$Latest"
  }
}
