import json
import os

import boto3


ec2 = boto3.client("ec2")
sns = boto3.client("sns")

MIN_SEVERITY = float(os.environ.get("MIN_SEVERITY", "7.0"))
QUARANTINE_SECURITY_GROUP_ID = os.environ.get("QUARANTINE_SECURITY_GROUP_ID")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")
DRY_RUN = os.environ.get("DRY_RUN", "true").lower() == "true"


def lambda_handler(event, context):
    detail = event.get("detail", {})
    severity = float(detail.get("severity", 0))
    finding_type = detail.get("type", "Unknown")
    instance_details = detail.get("resource", {}).get("instanceDetails", {})
    instance_id = instance_details.get("instanceId")

    if severity < MIN_SEVERITY:
        return response("ignored", "Finding severity is below the remediation threshold.")

    if not instance_id:
        return response("ignored", "The finding does not identify an EC2 instance.")

    if not QUARANTINE_SECURITY_GROUP_ID:
        raise ValueError("QUARANTINE_SECURITY_GROUP_ID is not configured.")

    if DRY_RUN:
        return response(
            "dry-run",
            f"Would isolate {instance_id} for finding {finding_type}.",
        )

    current_groups = get_security_groups(instance_id)

    ec2.create_tags(
        Resources=[instance_id],
        Tags=[
            {
                "Key": "OriginalSecurityGroups",
                "Value": ",".join(current_groups),
            },
            {
                "Key": "SecurityRemediationStatus",
                "Value": "Quarantined",
            },
        ],
    )

    ec2.modify_instance_attribute(
        InstanceId=instance_id,
        Groups=[QUARANTINE_SECURITY_GROUP_ID],
    )

    message = {
        "action": "EC2 instance quarantined",
        "instance_id": instance_id,
        "finding_type": finding_type,
        "severity": severity,
        "original_security_groups": current_groups,
        "quarantine_security_group": QUARANTINE_SECURITY_GROUP_ID,
    }

    if SNS_TOPIC_ARN:
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject="GuardDuty automated remediation",
            Message=json.dumps(message, indent=2),
        )

    return response("remediated", message)


def get_security_groups(instance_id):
    result = ec2.describe_instances(InstanceIds=[instance_id])
    instance = result["Reservations"][0]["Instances"][0]
    return [group["GroupId"] for group in instance.get("SecurityGroups", [])]


def response(status, message):
    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "status": status,
                "message": message,
            },
            default=str,
        ),
    }
