#!/usr/bin/env bash
set -euo pipefail

aws s3 cp build.zip s3://acme-logs-bucket/
aws lambda update-function-code --function-name ingest
