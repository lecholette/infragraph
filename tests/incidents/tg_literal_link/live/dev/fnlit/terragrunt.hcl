include "root" { path = find_in_parent_folders("root.hcl") }
terraform { source = "../../../modules//fn" }
inputs = { role_arn = "arn:aws:iam::111111111111:role/dev-app" }
