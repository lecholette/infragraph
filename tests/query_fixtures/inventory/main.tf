variable "tokens" {}
variable "policy" { default = "ELBSecurityPolicy-2016-08" }
variable "unset_policy" {}
variable "names" { default = ["a", "b"] }

locals { role_arn = aws_iam_role.r.arn }

data "aws_ami" "u" { most_recent = true }
data "aws_caller_identity" "me" {}

resource "aws_iam_role" "r" { name = "r" }

resource "aws_lambda_function" "f" {
  for_each = toset(var.names)
  role     = aws_iam_role.r.arn
  runtime  = "python3.12"
}

resource "aws_lambda_function" "g" {
  role    = local.role_arn
  runtime = "python3.9"
}

resource "aws_lb_listener" "l1" {
  protocol   = "HTTPS"
  ssl_policy = var.policy
}

resource "aws_lb_listener" "l2" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}

resource "aws_lb_listener" "l3" {
  protocol   = "HTTPS"
  ssl_policy = var.unset_policy
}

resource "aws_instance" "web" {
  count = 2
  metadata_options {
    http_tokens = "required"
  }
}

resource "aws_instance" "legacy" {
  metadata_options {
    http_tokens = var.tokens
  }
}

resource "aws_instance" "bare" {
  ami = data.aws_ami.u.id
}

module "net" {
  source   = "./modules/net"
  for_each = { x = "required", y = "optional" }
  tok      = each.value
}
