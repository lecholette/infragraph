resource "aws_security_group" "db" {
  name = "db"
}

resource "aws_db_instance" "main" {
  identifier             = "db"
  publicly_accessible    = false
  storage_encrypted      = true
  vpc_security_group_ids = [aws_security_group.db.id]
}

resource "aws_vpc_security_group_ingress_rule" "low" {
  security_group_id = aws_security_group.db.id
  cidr_ipv4         = "0.0.0.0/1"
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "high" {
  security_group_id = aws_security_group.db.id
  cidr_ipv4         = "128.0.0.0/1"
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}
