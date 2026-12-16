#!/usr/bin/env bash
set -euo pipefail

aws ec2 authorize-security-group-ingress --group-id sg-0abc123def4567890 --protocol tcp --port 22 --cidr 0.0.0.0/0
aws s3api put-bucket-policy --bucket acme-risky-bucket --policy file://policy.json
aws iam attach-role-policy --role-name deployer --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws s3 cp build.zip s3://$BUCKET_NAME/
