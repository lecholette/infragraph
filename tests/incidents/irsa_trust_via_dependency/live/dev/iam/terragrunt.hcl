include "root" { path = find_in_parent_folders("root.hcl") }
terraform { source = "../../../modules//iam" }
dependency "eks" { config_path = "../eks" }
inputs = {
  name = "app-irsa"
  oidc_provider_arn = dependency.eks.outputs.oidc_provider_arn
}
