resource "aws_ec2_managed_prefix_list" "private" {
  name        = "private"
  max_entries = 1

  entry {
    cidr        = "10.0.0.0/8"
    description = "vpc"
  }
}

resource "aws_security_group" "private_sg" {
  name = "private_sg"

  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    prefix_list_ids = [aws_ec2_managed_prefix_list.private.id]
  }
}

resource "aws_db_instance" "private_db" {
  identifier          = "private-db"
  publicly_accessible = false
  storage_encrypted   = true
  vpc_security_group_ids = [aws_security_group.private_sg.id]
}
