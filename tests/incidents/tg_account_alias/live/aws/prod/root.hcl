locals {
  account    = read_terragrunt_config(find_in_parent_folders("account.hcl"))
  account_id = local.account.locals.account_id
}
generate "provider" {
  path      = "provider.tf"
  if_exists = "overwrite"
  contents  = <<EOF
provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = ["${local.account_id}"]
}
EOF
}
