variable "public" {}
locals { first = var.public ? "0" : "10" }
resource "aws_vpc_security_group_ingress_rule" "r" {
  security_group_id = "sg-0123456789abcdef0"
  cidr_ipv4         = "${var.public ? "0" : "10"}.0.0.0/${var.public ? "0" : "8"}"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
