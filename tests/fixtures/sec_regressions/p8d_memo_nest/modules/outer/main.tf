variable "elevated" { type = bool }
module "inner" {
  source   = "../inner"
  elevated = var.elevated
}
output "actions" { value = module.inner.actions }
