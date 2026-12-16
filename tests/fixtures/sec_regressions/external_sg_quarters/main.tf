resource "aws_vpc_security_group_ingress_rule" "r1" {
  security_group_id = "sg-0123456789abcdef0"
  cidr_ipv4 = "0.0.0.0/2"
  from_port = 22
  to_port = 22
  ip_protocol = "tcp"
}
resource "aws_vpc_security_group_ingress_rule" "r2" {
  security_group_id = "sg-0123456789abcdef0"
  cidr_ipv4 = "64.0.0.0/2"
  from_port = 22
  to_port = 22
  ip_protocol = "tcp"
}
resource "aws_vpc_security_group_ingress_rule" "r3" {
  security_group_id = "sg-0123456789abcdef0"
  cidr_ipv4 = "128.0.0.0/2"
  from_port = 22
  to_port = 22
  ip_protocol = "tcp"
}
resource "aws_vpc_security_group_ingress_rule" "r4" {
  security_group_id = "sg-0123456789abcdef0"
  cidr_ipv4 = "192.0.0.0/2"
  from_port = 22
  to_port = 22
  ip_protocol = "tcp"
}
