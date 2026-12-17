variable "version" {
  type = string
}

resource "aws_instance" "enabled" {
  ami           = "ami-p8d"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }
}

resource "aws_launch_template" "tpl_enabled" {
  name_prefix   = "p8d-enabled-"
  image_id      = "ami-p8d"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }
}

resource "aws_instance" "via_enabled_template" {
  ami           = "ami-p8d"
  instance_type = "t3.micro"

  launch_template {
    id      = aws_launch_template.tpl_enabled.id
    version = "$Latest"
  }
}

resource "aws_launch_template" "tpl_disabled" {
  name_prefix   = "p8d-disabled-"
  image_id      = "ami-p8d"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint = "disabled"
    http_tokens   = "optional"
  }
}

resource "aws_instance" "via_var_version" {
  ami           = "ami-p8d"
  instance_type = "t3.micro"

  launch_template {
    id      = aws_launch_template.tpl_disabled.id
    version = var.version
  }
}

resource "aws_launch_template" "tpl_mixed" {
  for_each = {
    off = "disabled"
    on  = "enabled"
  }

  name_prefix   = "p8d-${each.key}-"
  image_id      = "ami-p8d"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint = each.value
    http_tokens   = "optional"
  }
}

resource "aws_instance" "via_pinned_version" {
  ami           = "ami-p8d"
  instance_type = "t3.micro"

  launch_template {
    id      = aws_launch_template.tpl_disabled.id
    version = 1
  }
}
