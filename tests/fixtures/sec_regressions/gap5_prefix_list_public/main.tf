resource "aws_ec2_managed_prefix_list" "open4" {
  name           = "open4"
  max_entries    = 1

  entry {
    cidr        = "0.0.0.0/0"
    description = "all v4"
  }
}

resource "aws_ec2_managed_prefix_list" "open6" {
  name           = "open6"
  max_entries    = 1

  entry {
    cidr        = "::/0"
    description = "all v6"
  }
}

resource "aws_security_group" "inline_sg" {
  name = "inline_sg"

  ingress {
    from_port        = 5432
    to_port          = 5432
    protocol         = "tcp"
    prefix_list_ids  = [aws_ec2_managed_prefix_list.open4.id]
  }
}

resource "aws_db_instance" "inline_db" {
  identifier          = "inline-db"
  publicly_accessible = false
  storage_encrypted   = true
  vpc_security_group_ids = [aws_security_group.inline_sg.id]
}

resource "aws_security_group" "rule_sg" {
  name = "rule_sg"
}

resource "aws_vpc_security_group_ingress_rule" "rule_v4" {
  security_group_id = aws_security_group.rule_sg.id
  prefix_list_id    = aws_ec2_managed_prefix_list.open4.id
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}

resource "aws_instance" "rule_vm" {
  ami                    = "ami-0123456789abcdef0"
  instance_type          = "t3.micro"
  vpc_security_group_ids = [aws_security_group.rule_sg.id]
}

resource "aws_security_group" "sgr_sg" {
  name = "sgr_sg"
}

resource "aws_security_group_rule" "rule_v6" {
  type              = "ingress"
  security_group_id = aws_security_group.sgr_sg.id
  prefix_list_ids   = [aws_ec2_managed_prefix_list.open6.id]
  from_port         = 5432
  to_port           = 5432
  protocol          = "tcp"
}

resource "aws_db_instance" "sgr_db" {
  identifier          = "sgr-db"
  publicly_accessible = false
  storage_encrypted   = true
  vpc_security_group_ids = [aws_security_group.sgr_sg.id]
}

resource "aws_vpc_security_group_ingress_rule" "external_pl" {
  security_group_id = "sg-external123"
  prefix_list_id    = aws_ec2_managed_prefix_list.open4.id
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_security_group" "ext_literal_sg" {
  name = "ext_literal_sg"
}

resource "aws_vpc_security_group_ingress_rule" "ext_literal" {
  security_group_id = aws_security_group.ext_literal_sg.id
  prefix_list_id    = "pl-12345678"
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}

resource "aws_db_instance" "ext_literal_db" {
  identifier          = "ext-literal-db"
  publicly_accessible = false
  storage_encrypted   = true
  vpc_security_group_ids = [aws_security_group.ext_literal_sg.id]
}
