variable "x" {}
resource "aws_vpc_security_group_ingress_rule" "r" {
  security_group_id = "sg-0123456789abcdef0"
  cidr_ipv4         = "10.${var.x}/1"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
resource "aws_vpc_security_group_ingress_rule" "z" {
  security_group_id = "sg-0123456789abcdef0"
  cidr_ipv4         = "0.${var.x}"
  from_port         = 23
  to_port           = 23
  ip_protocol       = "tcp"
}
