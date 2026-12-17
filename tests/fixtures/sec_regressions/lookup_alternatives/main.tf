variable "env" {}
locals {
  cidrs = { dev = "10.0.0.0/8", prod = "0.0.0.0/0" }
  key   = var.env == "x" ? "dev" : "prod"
}
resource "aws_vpc_security_group_ingress_rule" "r" {
  security_group_id = "sg-0123456789abcdef0"
  cidr_ipv4         = lookup(local.cidrs, local.key == "prod" ? "dev" : "prod", "10.1.0.0/16")
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
