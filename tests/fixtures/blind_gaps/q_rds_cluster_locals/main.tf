variable "environment" {
  default = "dev"
}

variable "unknown_environment" {
  type = string
}

locals {
  profiles = {
    prod = {
      encrypted = true
      public    = false
    }
    dev = {
      encrypted = false
      public    = true
    }
  }
  selected = local.profiles[var.environment]
  unknown  = local.profiles[var.unknown_environment]
}

resource "aws_rds_cluster" "database" {
  cluster_identifier    = "database"
  engine                = "aurora-mysql"
  storage_encrypted     = local.selected.encrypted
  publicly_accessible   = local.selected.public
}

resource "aws_rds_cluster" "unknown_values" {
  cluster_identifier    = "unknown-database"
  engine                = "aurora-mysql"
  storage_encrypted     = local.unknown.encrypted
  publicly_accessible   = local.unknown.public
}
