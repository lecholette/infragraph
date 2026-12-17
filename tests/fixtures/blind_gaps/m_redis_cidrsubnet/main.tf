locals {
  open_cidr = format(
    "%[1]s/%[2]d",
    split("/", "0.0.0.0/0")[0],
    0,
  )
  subnet_cidr = cidrsubnet("0.0.0.0/0", 0, 0)
}

resource "aws_security_group" "redis" {}

resource "aws_vpc_security_group_ingress_rule" "redis" {
  security_group_id = aws_security_group.redis.id
  cidr_ipv4         = format("%s", local.subnet_cidr)
  from_port         = 6379
  to_port           = 6379
  ip_protocol       = "tcp"
}

resource "aws_elasticache_cluster" "redis" {
  cluster_id         = "cache"
  engine             = "redis"
  security_group_ids = [aws_security_group.redis.id]
}

resource "aws_security_group" "redis_local" {}

resource "aws_vpc_security_group_ingress_rule" "redis_local" {
  security_group_id = aws_security_group.redis_local.id
  cidr_ipv4         = local.open_cidr
  from_port         = 6379
  to_port           = 6379
  ip_protocol       = "tcp"
}

resource "aws_elasticache_replication_group" "redis" {
  replication_group_id = "redis"
  security_group_ids   = [aws_security_group.redis_local.id]
}
