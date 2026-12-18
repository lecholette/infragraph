resource "aws_iam_openid_connect_provider" "eks" {
  url = "https://oidc.eks.us-east-1.amazonaws.com/id/ABC"
  client_id_list = ["sts.amazonaws.com"]
  thumbprint_list = ["0000000000000000000000000000000000000000"]
}
output "oidc_provider_arn" { value = aws_iam_openid_connect_provider.eks.arn }
