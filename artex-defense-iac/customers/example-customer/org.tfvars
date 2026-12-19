security_admin_account_id            = "222222222222"
scp_target_ids                       = ["ou-xxxx-sandbox"] # start with a TEST OU
bedrock_mode                         = "restrict_api_keys" # deny_all | restrict_api_keys | off
enable_instance_credential_perimeter = false               # enable only after VPC endpoints are in place
sensitive_bucket_arns                = ["arn:aws:s3:::customer-pii-bucket"]
alert_emails                         = ["secops@customer.example"]
