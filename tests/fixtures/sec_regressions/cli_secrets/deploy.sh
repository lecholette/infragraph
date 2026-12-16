aws ssm put-parameter --name /app/db --value "Hunter2LiteralA" --type SecureString
aws cloudformation deploy --stack-name s --template-file t.yml --parameter-overrides DbPassword=Hunter2LiteralB
aws lambda update-function-configuration --function-name f --environment "Variables={API_KEY=Hunter2LiteralC}"
aws secretsmanager put-secret-value --secret-id s --secret-string Hunter2LiteralD
aws rds create-db-instance --db-instance-identifier d --master-user-password Hunter2LiteralE
