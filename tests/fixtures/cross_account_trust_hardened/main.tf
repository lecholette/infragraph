terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

data "aws_iam_policy_document" "deployer_assume" {
  statement {
    sid     = "CrossAccountDeploy"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::999999999999:root"]
    }

    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = ["acme-deploy-external-id"]
    }
  }
}

resource "aws_iam_role" "deployer" {
  name               = "acme-deployer"
  assume_role_policy = data.aws_iam_policy_document.deployer_assume.json
}

resource "aws_iam_role_policy" "deployer" {
  name = "acme-deployer-policy"
  role = aws_iam_role.deployer.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = "arn:aws:iam::123456789012:role/deploy-target"
      }
    ]
  })
}
