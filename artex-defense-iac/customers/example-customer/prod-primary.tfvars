is_primary_region          = true
in_organization            = true
alert_emails               = ["secops@customer.example"]
imds_hop_limit             = 2 # 2 if containers on EC2 need IMDS
enable_ai_guard            = true
monthly_bedrock_budget_usd = 500

enable_network_logging = true
vpc_ids                = ["vpc-0123456789abcdef0"]
central_log_bucket_arn = "arn:aws:s3:::customer-log-archive"

enable_dns_firewall         = true
dns_managed_domain_list_ids = ["rslvr-fdl-xxxxxxxx", "rslvr-fdl-yyyyyyyy"]
dns_firewall_action         = "ALERT" # flip to BLOCK after review

enable_waf        = true
waf_resource_arns = ["arn:aws:elasticloadbalancing:ap-southeast-1:333333333333:loadbalancer/app/web/abc"]
waf_count_only    = true # flip to false after review

# Active defence
enable_auto_containment = true
containment_dry_run     = true # flip to false after a week of reviewing SNS "would ..." messages
enable_deception        = true # honeytoken IAM user + secret
# cloudtrail_log_group_name = "aws-cloudtrail-logs-account"   # if this account has its own trail -> CWL
