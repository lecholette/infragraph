resource "aws_vpc_security_group_ingress_rule" "r" {
  security_group_id = "sg-0123456789abcdef0"
  cidr_ipv4 = format("%200000000s", "0.0.0.0/0")
  from_port = 22
  to_port = 22
  ip_protocol = "tcp"
}
