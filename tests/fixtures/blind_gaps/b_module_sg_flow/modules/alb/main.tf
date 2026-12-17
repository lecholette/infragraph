variable "sg_id" {}

resource "aws_lb" "public" {
  name               = "public"
  internal           = false
  load_balancer_type = "application"
  security_groups    = [var.sg_id]
}
