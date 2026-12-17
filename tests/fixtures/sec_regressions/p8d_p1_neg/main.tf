variable "n" {
  type    = number
  default = 0
}

resource "aws_security_group" "web" {
  name   = "p8d-p1-neg-web"
  vpc_id = "vpc-p8d"

  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "zero" {
  count = var.n
  ami   = "ami-p8d"

  instance_type          = "t3.micro"
  vpc_security_group_ids = [aws_security_group.web.id]
}
