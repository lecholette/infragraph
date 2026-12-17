variable "policy" {
  default = "ELBSecurityPolicy-TLS-1-1-2017-01"
}

resource "aws_lb_listener" "in_module" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/m/1"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = var.policy
}
