variable "environment" {
  default = "legacy"
}

variable "policies" {
  type = map(string)
  default = {
    legacy = "ELBSecurityPolicy-2016-08"
    modern = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  }
}

module "listener" {
  source = "./modules/listener"
  policy = lookup(var.policies, var.environment)
}

module "foreach_listener" {
  for_each = {
    old = "ELBSecurityPolicy-2016-08"
    new = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  }
  source = "./modules/foreach_listener"
  policy = each.value
}

module "unknown_listener" {
  source = "./modules/unknown_listener"
}
