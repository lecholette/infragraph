variable "role_name" {}
resource "aws_iam_instance_profile" "p" {
  name = "p"
  role = var.role_name
}
resource "aws_instance" "i" {
  ami = "ami-1"
  instance_type = "t3.micro"
  iam_instance_profile = aws_iam_instance_profile.p.name
}
