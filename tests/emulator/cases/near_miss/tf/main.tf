# Deny cases for scripts/emulator_smoke.sh. infragraph reports no ACC001 on any of these roles, and the AWS Emulator
# must deny every escalation catalog entry for them. If infragraph ever misses an escalation here, or the emulator
# stops answering deny, the smoke run shows DISAGREE.
provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = ["111111111111"]
}

locals {
  trust = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}

# PassRole without anything to launch with
resource "aws_iam_role" "passrole_only" {
  name               = "ig-near-passrole"
  assume_role_policy = local.trust
}
resource "aws_iam_role_policy" "passrole_only" {
  name   = "passrole"
  role   = aws_iam_role.passrole_only.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["iam:PassRole", "s3:GetObject"], Resource = "*" }] })
}

# launch actions without PassRole
resource "aws_iam_role" "launch_only" {
  name               = "ig-near-launch"
  assume_role_policy = local.trust
}
resource "aws_iam_role_policy" "launch_only" {
  name   = "launch"
  role   = aws_iam_role.launch_only.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["lambda:CreateFunction", "ec2:RunInstances"], Resource = "*" }] })
}

# iam:* allowed, then denied outright
resource "aws_iam_role" "denied" {
  name               = "ig-near-denied"
  assume_role_policy = local.trust
}
resource "aws_iam_role_policy" "denied" {
  name = "deny"
  role = aws_iam_role.denied.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Effect = "Allow", Action = "iam:*", Resource = "*" },
    { Effect = "Deny", Action = "iam:*", Resource = "*" },
  ] })
}
