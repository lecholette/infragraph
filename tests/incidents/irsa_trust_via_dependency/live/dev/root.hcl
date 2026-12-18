generate "provider" {
  path = "provider.tf"
  if_exists = "overwrite"
  contents = <<EOF2
provider "aws" {
  region = "us-east-1"
  allowed_account_ids = ["111122223333"]
}
EOF2
}
