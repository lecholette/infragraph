# Pilot report: `show`/`coverage` called a policy UNRESOLVED that `exposure` had read in full. The policy views
# now read statements through the same IAM authority as exposure; a hole in any statement keeps them unresolved.
provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = ["111111111111"]
}

variable "bucket" {
  default = "acme-artifacts"
}

variable "unset" {}

variable "issuer" {
  default = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
}

# --- resolved: every statement field is known

data "aws_iam_policy_document" "trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "read" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${var.bucket}/*"]
  }
  statement {
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = ["arn:aws:s3:::acme-logs"]
  }
}

resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

resource "aws_iam_role_policy" "read" {
  role   = aws_iam_role.app.id
  policy = data.aws_iam_policy_document.read.json
}

resource "aws_iam_policy" "inline" {
  name   = "inline"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::${var.bucket}/*" }] })
}

# --- unresolved: a hole in one statement field, or a part of the value the IAM reader does not see

data "aws_iam_policy_document" "hole" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::acme-logs/*"]
  }
  statement {
    actions   = ["s3:PutObject"]
    resources = ["arn:aws:s3:::${var.unset}/*"]
  }
}

# exposure does not evaluate an interpolated condition key (EXP008 says the sub condition is unresolved)
data "aws_iam_policy_document" "irsa" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = ["arn:aws:iam::111111111111:oidc-provider/${var.issuer}"]
    }
    condition {
      test     = "StringEquals"
      variable = "${var.issuer}:sub"
      values   = ["system:serviceaccount:app:web"]
    }
  }
}

data "aws_iam_policy_document" "merged" {
  source_policy_documents = [data.aws_iam_policy_document.read.json]
  statement {
    actions   = ["s3:DeleteObject"]
    resources = ["arn:aws:s3:::acme-logs/*"]
  }
}

data "aws_iam_policy_document" "dyn" {
  statement {
    actions = ["sts:AssumeRole"]
    dynamic "principals" {
      for_each = ["ec2.amazonaws.com"]
      content {
        type        = "Service"
        identifiers = [principals.value]
      }
    }
  }
}

variable "use_read" {
  default = true
}

locals {
  extra = { Effect = "Allow", Action = "iam:*", Resource = "*" }
}

resource "aws_iam_policy" "hole" {
  name   = "hole"
  policy = data.aws_iam_policy_document.hole.json
}

resource "aws_iam_role" "irsa" {
  name               = "irsa"
  assume_role_policy = data.aws_iam_policy_document.irsa.json
}

resource "aws_iam_policy" "merged" {
  name   = "merged"
  policy = data.aws_iam_policy_document.merged.json
}

resource "aws_iam_policy" "built" {
  name   = "built"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }, local.extra] })
}

resource "aws_iam_role" "dyn" {
  name               = "dyn"
  assume_role_policy = data.aws_iam_policy_document.dyn.json
}

resource "aws_iam_policy" "choice" {
  name   = "choice"
  policy = var.use_read ? data.aws_iam_policy_document.read.json : data.aws_iam_policy_document.trust.json
}
