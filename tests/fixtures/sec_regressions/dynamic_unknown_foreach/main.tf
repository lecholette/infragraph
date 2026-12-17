variable "rules" {}
resource "aws_security_group" "db" {
  name = "db"
  dynamic "ingress" {
    for_each = var.rules
    content {
      from_port   = 5432
      to_port     = 5432
      protocol    = "tcp"
      cidr_blocks = ingress.value
    }
  }
}
resource "aws_db_instance" "d" {
  identifier             = "d"
  vpc_security_group_ids = [aws_security_group.db.id]
}
