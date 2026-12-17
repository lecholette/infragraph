locals {
  l0 = "0.0.0.0/0"
  l1 = join("", [local.l0, local.l0])
  l2 = join("", [local.l1, local.l1])
  l3 = join("", [local.l2, local.l2])
  l4 = join("", [local.l3, local.l3])
  l5 = join("", [local.l4, local.l4])
  l6 = join("", [local.l5, local.l5])
  l7 = join("", [local.l6, local.l6])
  l8 = join("", [local.l7, local.l7])
  l9 = join("", [local.l8, local.l8])
  l10 = join("", [local.l9, local.l9])
  l11 = join("", [local.l10, local.l10])
  l12 = join("", [local.l11, local.l11])
  l13 = join("", [local.l12, local.l12])
  l14 = join("", [local.l13, local.l13])
  l15 = join("", [local.l14, local.l14])
  l16 = join("", [local.l15, local.l15])
  l17 = join("", [local.l16, local.l16])
  l18 = join("", [local.l17, local.l17])
  l19 = join("", [local.l18, local.l18])
  l20 = join("", [local.l19, local.l19])
  l21 = join("", [local.l20, local.l20])
  l22 = join("", [local.l21, local.l21])
}
resource "aws_vpc_security_group_ingress_rule" "r" {
  security_group_id = "sg-0123456789abcdef0"
  cidr_ipv4 = local.l22
  from_port = 22
  to_port = 22
  ip_protocol = "tcp"
}
