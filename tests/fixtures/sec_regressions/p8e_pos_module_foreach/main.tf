locals {
  queues = {
    alpha = "a"
    beta  = "b"
  }
}

module "fan" {
  for_each = local.queues
  source   = "./modules/fan"
  name     = each.key
}
