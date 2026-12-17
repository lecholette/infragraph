resource "aws_security_group" "open" {
  name = "open"

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_rds_cluster" "db" {
  cluster_identifier     = "db"
  vpc_security_group_ids = [aws_security_group.open.id]
}

resource "aws_rds_cluster_instance" "db" {
  identifier         = "db-instance"
  cluster_identifier = aws_rds_cluster.db.id
  instance_class     = "db.t3.micro"
  vpc_security_group_ids = [aws_security_group.open.id]
}

resource "aws_elasticache_replication_group" "redis" {
  replication_group_id = "redis"
  security_group_ids   = [aws_security_group.open.id]
}

resource "aws_elasticache_cluster" "cache" {
  cluster_id         = "cache"
  engine             = "redis"
  security_group_ids = [aws_security_group.open.id]
}

resource "aws_eks_cluster" "eks" {
  name     = "eks"
  role_arn = "arn:aws:iam::111122223333:role/eks"

  vpc_config {
    security_group_ids = [aws_security_group.open.id]
  }
}
