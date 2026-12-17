data "aws_security_group" "shared" { name = "shared" }
resource "aws_vpc_security_group_ingress_rule" "r" {
  security_group_id = data.aws_security_group.shared.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
