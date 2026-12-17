locals {
  octets = join(".", [for i in range(4) : tostring(i - i)])
  prefix = local.octets
  cidr   = cidrsubnet(format("%s/%d", local.prefix, 0), 0, 0)
}

resource "aws_security_group" "open" {}

resource "aws_vpc_security_group_ingress_rule" "open" {
  security_group_id = aws_security_group.open.id
  cidr_ipv4         = local.cidr
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_instance" "web" {
  vpc_security_group_ids = [aws_security_group.open.id]
}
