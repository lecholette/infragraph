variable "sg_id" {}

resource "aws_vpc_security_group_ingress_rule" "open" {
  security_group_id = var.sg_id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
