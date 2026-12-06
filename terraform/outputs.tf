output "lambda_function_name" {
  description = "Name of the automated remediation Lambda function."
  value       = aws_lambda_function.remediation.function_name
}

output "guardduty_detector_id" {
  description = "ID of the GuardDuty detector."
  value       = try(aws_guardduty_detector.main[0].id, null)
}

output "eventbridge_rule_name" {
  description = "Name of the high-severity GuardDuty event rule."
  value       = aws_cloudwatch_event_rule.guardduty_high_severity.name
}

output "quarantine_security_group_id" {
  description = "Security group used to isolate affected EC2 instances."
  value       = aws_security_group.quarantine.id
}

output "sns_topic_arn" {
  description = "SNS topic used for remediation notifications."
  value       = aws_sns_topic.remediation_alerts.arn
}

output "cloudtrail_name" {
  description = "Name of the CloudTrail audit trail."
  value       = aws_cloudtrail.remediation_audit.name
}

output "cloudtrail_bucket_name" {
  description = "S3 bucket containing CloudTrail audit logs."
  value       = aws_s3_bucket.cloudtrail.id
}
