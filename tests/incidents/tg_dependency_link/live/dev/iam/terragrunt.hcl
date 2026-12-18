include "root" { path = find_in_parent_folders("root.hcl") }
terraform { source = "../../../modules//iam" }
inputs = { name = "dev-app", target_arn = "arn:aws:iam::222222222222:role/prod-admin" }
