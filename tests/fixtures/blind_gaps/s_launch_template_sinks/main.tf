resource "aws_security_group" "open" {}

resource "aws_vpc_security_group_ingress_rule" "v6" {
  for_each = toset(["::/1", "8000::/1"])

  security_group_id = aws_security_group.open.id
  cidr_ipv6         = each.value
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_launch_template" "web" {
  network_interfaces {
    security_groups = [aws_security_group.open.id]
  }
}

resource "aws_autoscaling_group" "web" {
  launch_template {
    id = aws_launch_template.web.id
  }
}

resource "aws_eks_node_group" "web" {
  launch_template {
    id = aws_launch_template.web.id
  }
}
