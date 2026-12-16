resource "aws_security_group" "db" {
  name = "db"
}

resource "aws_db_instance" "main" {
  identifier             = "db"
  publicly_accessible    = false
  storage_encrypted      = true
  vpc_security_group_ids = [aws_security_group.db.id]
}
