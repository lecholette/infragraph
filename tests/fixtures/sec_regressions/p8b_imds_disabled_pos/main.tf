resource "aws_instance" "own_disabled" {
  ami           = "ami-p8b"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint = "disabled"
    http_tokens   = "optional"
  }
}

resource "aws_instance" "tokens_required" {
  ami           = "ami-p8b"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
}

resource "aws_launch_template" "tpl_disabled" {
  name_prefix   = "p8b-"
  image_id      = "ami-p8b"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint = "disabled"
  }
}

resource "aws_instance" "via_template" {
  ami           = "ami-p8b"
  instance_type = "t3.micro"

  launch_template {
    id      = aws_launch_template.tpl_disabled.id
    version = "$Latest"
  }
}

resource "aws_autoscaling_group" "via_template" {
  name                = "p8b-asg"
  min_size            = 0
  max_size            = 1
  desired_capacity    = 1
  vpc_zone_identifier = ["subnet-p8b"]

  launch_template {
    id      = aws_launch_template.tpl_disabled.id
    version = "$Latest"
  }
}
