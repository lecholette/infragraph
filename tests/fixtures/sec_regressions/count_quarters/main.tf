variable "cidrs" { type = list(string) }
resource "aws_security_group" "db" { name = "db" }
resource "aws_db_instance" "main" {
  identifier             = "db"
  vpc_security_group_ids = [aws_security_group.db.id]
}
resource "aws_vpc_security_group_ingress_rule" "r" {
  count             = 4
  security_group_id = aws_security_group.db.id
  cidr_ipv4         = var.cidrs[count.index]
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}
