resource "aws_security_group" "eks" {}

resource "aws_vpc_security_group_ingress_rule" "api" {
  for_each = {
    probes  = "0.0.0.0/0"
    metrics = "10.0.0.0/8"
  }
  security_group_id = aws_security_group.eks.id
  cidr_ipv4         = each.value
  from_port         = 10250
  to_port           = 10250
  ip_protocol       = "tcp"
}

resource "aws_eks_cluster" "eks" {
  name     = "eks"
  role_arn = "arn:aws:iam::111122223333:role/eks"

  vpc_config {
    security_group_ids = [aws_security_group.eks.id]
  }
}
