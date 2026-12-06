import importlib.util
import json
import os
import sys
import types
import unittest
from pathlib import Path


class FakeEC2:
    def __init__(self):
        self.modified = []
        self.tagged = []

    def describe_instances(self, InstanceIds):
        return {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": InstanceIds[0],
                            "SecurityGroups": [{"GroupId": "sg-original123"}],
                        }
                    ]
                }
            ]
        }

    def create_tags(self, Resources, Tags):
        self.tagged.append({"Resources": Resources, "Tags": Tags})

    def modify_instance_attribute(self, InstanceId, Groups):
        self.modified.append(
            {
                "InstanceId": InstanceId,
                "Groups": Groups,
            }
        )


class FakeSNS:
    def __init__(self):
        self.messages = []

    def publish(self, **kwargs):
        self.messages.append(kwargs)


def load_remediation_module(dry_run):
    fake_ec2 = FakeEC2()
    fake_sns = FakeSNS()

    fake_boto3 = types.SimpleNamespace(
        client=lambda service: fake_ec2 if service == "ec2" else fake_sns
    )
    sys.modules["boto3"] = fake_boto3

    os.environ["MIN_SEVERITY"] = "7.0"
    os.environ["QUARANTINE_SECURITY_GROUP_ID"] = "sg-quarantine123"
    os.environ["SNS_TOPIC_ARN"] = "arn:aws:sns:us-east-2:111122223333:alerts"
    os.environ["DRY_RUN"] = str(dry_run).lower()

    path = Path(__file__).parents[1] / "lambda" / "remediate.py"
    spec = importlib.util.spec_from_file_location("remediate", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module, fake_ec2, fake_sns


def load_event():
    path = Path(__file__).parents[1] / "events" / "sample-guardduty-finding.json"
    return json.loads(path.read_text())


class RemediationTests(unittest.TestCase):
    def test_high_severity_finding_is_safe_in_dry_run(self):
        module, fake_ec2, fake_sns = load_remediation_module(True)

        result = module.lambda_handler(load_event(), None)
        body = json.loads(result["body"])

        self.assertEqual(body["status"], "dry-run")
        self.assertEqual(fake_ec2.modified, [])
        self.assertEqual(fake_sns.messages, [])

    def test_high_severity_finding_quarantines_instance(self):
        module, fake_ec2, fake_sns = load_remediation_module(False)

        result = module.lambda_handler(load_event(), None)
        body = json.loads(result["body"])

        self.assertEqual(body["status"], "remediated")
        self.assertEqual(
            fake_ec2.modified[0]["Groups"],
            ["sg-quarantine123"],
        )
        self.assertEqual(len(fake_ec2.tagged), 1)
        self.assertEqual(len(fake_sns.messages), 1)

    def test_low_severity_finding_is_ignored(self):
        module, fake_ec2, fake_sns = load_remediation_module(False)
        event = load_event()
        event["detail"]["severity"] = 3.0

        result = module.lambda_handler(event, None)
        body = json.loads(result["body"])

        self.assertEqual(body["status"], "ignored")
        self.assertEqual(fake_ec2.modified, [])
        self.assertEqual(fake_sns.messages, [])


if __name__ == "__main__":
    unittest.main()
