resource "aws_vpc" "main" {
  cidr_block = "10.11.0.0/16"
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.main.id
}

resource "aws_subnet" "web" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.11.1.0/24"
  map_public_ip_on_launch = false
}

resource "aws_route_table" "rt" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
}

resource "aws_route_table_association" "web" {
  subnet_id      = aws_subnet.web.id
  route_table_id = aws_route_table.rt.id
}

resource "aws_security_group" "web" {
  name   = "p8bfix-eip-eni"
  vpc_id = aws_vpc.main.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "direct" {
  ami                    = "ami-p8bfix"
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.web.id
  vpc_security_group_ids = [aws_security_group.web.id]

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
}

resource "aws_eip" "direct" {
  domain            = "vpc"
  network_interface = aws_instance.direct.primary_network_interface_id
}

resource "aws_network_interface" "attached" {
  subnet_id = aws_subnet.web.id
}

resource "aws_instance" "attached" {
  ami                    = "ami-p8bfix"
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.web.id
  vpc_security_group_ids = [aws_security_group.web.id]

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
}

resource "aws_network_interface_attachment" "attached" {
  instance_id          = aws_instance.attached.id
  network_interface_id = aws_network_interface.attached.id
}

resource "aws_eip_association" "attached" {
  network_interface_id = aws_network_interface.attached.id
  allocation_id        = aws_eip.attached.id
}

resource "aws_eip" "attached" {
  domain = "vpc"
}
