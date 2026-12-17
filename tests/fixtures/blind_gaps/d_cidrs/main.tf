locals {
  open_cidr = "0.0.0.0/0"
}

variable "default_cidrs" {
  type    = list(string)
  default = ["0.0.0.0/0"]
}

resource "aws_security_group" "local_sg" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [local.open_cidr]
  }
}

resource "aws_db_instance" "local_db" {
  identifier             = "local-db"
  vpc_security_group_ids = [aws_security_group.local_sg.id]
}

resource "aws_security_group" "var_sg" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.default_cidrs
  }
}

resource "aws_db_instance" "var_db" {
  identifier             = "var-db"
  vpc_security_group_ids = [aws_security_group.var_sg.id]
}

resource "aws_security_group" "fn_sg" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [
      cidrsubnet("8.0.0.0/8", 8, 0),
      format("%s/%s", "9.0.0.0", "16"),
    ]
  }
}

resource "aws_db_instance" "fn_db" {
  identifier             = "fn-db"
  vpc_security_group_ids = [aws_security_group.fn_sg.id]
}

resource "aws_security_group" "v6_sg" {
  ipv6_cidr_blocks = ["::/1", "8000::/1"]
  ingress {
    from_port        = 443
    to_port          = 443
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/1", "8000::/1"]
  }
}

resource "aws_db_instance" "v6_db" {
  identifier             = "v6-db"
  vpc_security_group_ids = [aws_security_group.v6_sg.id]
}

resource "aws_security_group" "counted" {
  count = 2

  dynamic "ingress" {
    for_each = ["10.0.0.0/8", "0.0.0.0/0"]
    content {
      from_port   = 443
      to_port     = 443
      protocol    = "tcp"
      cidr_blocks = [ingress.value]
    }
  }
}

resource "aws_db_instance" "counted_db" {
  identifier             = "counted-db"
  vpc_security_group_ids = [aws_security_group.counted[0].id]
}
