resource "aws_security_group" "services" {}

resource "aws_vpc_security_group_ingress_rule" "alpha" {
  security_group_id = aws_security_group.services.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "beta" {
  security_group_id = aws_security_group.services.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "gamma" {
  security_group_id = aws_security_group.services.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}

resource "aws_db_instance" "db" {
  identifier             = "db"
  storage_encrypted      = true
  publicly_accessible    = false
  vpc_security_group_ids = [aws_security_group.services.id]
}

resource "aws_security_group" "v6" {}

resource "aws_vpc_security_group_ingress_rule" "v6_lo" {
  security_group_id = aws_security_group.v6.id
  cidr_ipv6         = "::/1"
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "v6_hi" {
  security_group_id = aws_security_group.v6.id
  cidr_ipv6         = "8000::/1"
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}

resource "aws_db_instance" "v6_db" {
  identifier             = "v6-db"
  storage_encrypted      = true
  publicly_accessible    = false
  vpc_security_group_ids = [aws_security_group.v6.id]
}

resource "aws_security_group" "ports" {}

resource "aws_vpc_security_group_ingress_rule" "p22" {
  security_group_id = aws_security_group.ports.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "p80" {
  security_group_id = aws_security_group.ports.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 80
  to_port           = 80
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "p443" {
  security_group_id = aws_security_group.ports.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_eks_cluster" "ports" {
  name     = "ports"
  role_arn = "arn:aws:iam::111122223333:role/eks"

  vpc_config {
    security_group_ids = [aws_security_group.ports.id]
  }
}
