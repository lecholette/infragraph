resource "aws_security_group" "db" {
  name = "db"
}

resource "aws_db_instance" "main" {
  identifier             = "db"
  publicly_accessible    = false
  storage_encrypted      = true
  vpc_security_group_ids = [aws_security_group.db.id]
}

resource "aws_security_group_rule" "pg" {
  type              = "ingress"
  security_group_id = aws_security_group.db.id
  ipv6_cidr_blocks  = ["::/0"]
  from_port         = 5432
  to_port           = 5432
  protocol          = "tcp"
}
