variable "cidrs" { type = list(list(string)) }
resource "aws_security_group" "db" {
  count = 2
  name  = "db-${count.index}"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = var.cidrs[count.index]
  }
}
resource "aws_db_instance" "main" {
  identifier             = "db"
  vpc_security_group_ids = [aws_security_group.db[1].id]
}
resource "aws_lambda_function" "f" {
  function_name = "f"
  environment {
    variables = { DB_PASSWORD = var.pw_in_plan }
  }
}
