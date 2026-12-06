variable "aws_region" {
  description = "AWS region used for the security automation lab."
  type        = string
  default     = "us-east-2"
}

variable "minimum_severity" {
  description = "Minimum GuardDuty severity that triggers remediation."
  type        = number
  default     = 7
}

variable "dry_run" {
  description = "When true, Lambda reports the action without changing EC2."
  type        = bool
  default     = true
}

variable "alert_email" {
  description = "Optional email address for remediation notifications."
  type        = string
  default     = ""
}

variable "enable_guardduty" {
  description = "Enable GuardDuty when the AWS account supports advanced security services"
  type        = bool
  default     = false
}
