variable "policy" {}

variable "extras" {
  type    = map(string)
  default = {}
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/m/1"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = var.policy
}
