include "root" { path = find_in_parent_folders("root.hcl") }
terraform { source = "../../../modules//fn" }
dependency "iam" { config_path = "../iam" }
inputs = { role_arn = dependency.iam.outputs.role_arn }
