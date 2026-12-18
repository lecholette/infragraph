include "root" { path = find_in_parent_folders("root.hcl") }
terraform { source = "../../../modules//ec2" }
inputs = { role_name = "dev-app" }
