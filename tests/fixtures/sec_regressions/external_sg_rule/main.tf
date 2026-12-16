variable "db_sg_id" {}

resource "aws_vpc_security_group_ingress_rule" "pg" {
  security_group_id = "sg-0123456789abcdef0"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}
