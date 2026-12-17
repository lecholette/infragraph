variable "expose" {
  type = bool
}

variable "profile" {
  default = "public"
}

variable "cidr_map" {
  type = map(string)
  default = {
    public  = "0.0.0.0/0"
    private = "10.0.0.0/8"
  }
}

locals {
  selected   = lookup(var.cidr_map, var.profile, "10.0.0.0/8")
  list_cidrs = [for c in [var.cidr_map["public"], "10.0.0.0/8"] : c]
}

resource "aws_security_group" "cond" {}

resource "aws_vpc_security_group_ingress_rule" "cond" {
  security_group_id = aws_security_group.cond.id
  cidr_ipv4         = var.expose ? "0.0.0.0/0" : "10.0.0.0/8"
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}

resource "aws_db_instance" "cond_db" {
  identifier             = "cond-db"
  storage_encrypted      = true
  publicly_accessible    = false
  vpc_security_group_ids = [aws_security_group.cond.id]
}

resource "aws_security_group" "lookup" {}

resource "aws_vpc_security_group_ingress_rule" "lookup" {
  security_group_id = aws_security_group.lookup.id
  cidr_ipv4         = local.selected
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}

resource "aws_db_instance" "lookup_db" {
  identifier             = "lookup-db"
  storage_encrypted      = true
  publicly_accessible    = false
  vpc_security_group_ids = [aws_security_group.lookup.id]
}

resource "aws_security_group" "comprehension" {}

resource "aws_vpc_security_group_ingress_rule" "comprehension" {
  security_group_id = aws_security_group.comprehension.id
  cidr_ipv4         = local.list_cidrs[0]
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}

resource "aws_db_instance" "comprehension_db" {
  identifier             = "comprehension-db"
  storage_encrypted      = true
  publicly_accessible    = false
  vpc_security_group_ids = [aws_security_group.comprehension.id]
}
