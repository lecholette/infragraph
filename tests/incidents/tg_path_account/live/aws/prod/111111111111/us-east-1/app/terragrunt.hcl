terraform { source = "../../../../../../modules//app" }
generate "provider" {
  path = "provider.tf"
  if_exists = "overwrite"
  contents = <<EOF2
provider "aws" {
  region = "us-east-1"
}
EOF2
}
inputs = {
  aws_account_id = get_aws_account_id()
}
