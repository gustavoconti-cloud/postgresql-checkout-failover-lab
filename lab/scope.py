"""Bind the kit to one opt-in lab stack in the operator's account."""

import os
import re
from dataclasses import dataclass


REGION = "us-east-1"
PURPOSE = "postgres16-failover-lab"
READY = {"CREATE_COMPLETE", "UPDATE_COMPLETE"}
PHYSICAL = {
    "Runner": "RunnerInstance",
    "Bucket": "TransportBucket",
    "RdsId": "PostgreSql",
    "ClusterId": "Aurora",
    "AuroraWriterId": "AuroraWriter",
    "AuroraReaderId": "AuroraReader",
}


@dataclass(frozen=True)
class Scope:
    profile: str
    account: str
    stack_id: str
    name: str
    run_tag: str

    @classmethod
    def from_env(cls):
        profile = os.environ.get("LAB_AWS_PROFILE", "")
        account = os.environ.get("LAB_EXPECTED_ACCOUNT", "")
        stack_id = os.environ.get("LAB_STACK_ID", "")
        run_tag = os.environ.get("LAB_RUN_TAG", "")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@+-]{0,127}", profile):
            raise ValueError("Set LAB_AWS_PROFILE to an explicit local AWS CLI profile.")
        if not re.fullmatch(r"[0-9]{12}", account):
            raise ValueError("Set LAB_EXPECTED_ACCOUNT to the authorized 12-digit account ID.")
        match = re.fullmatch(
            rf"arn:aws:cloudformation:{REGION}:{account}:stack/([A-Za-z][A-Za-z0-9-]{{0,127}})/"
            r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", stack_id
        )
        if not match:
            raise ValueError("Set LAB_STACK_ID to the full us-east-1 stack ARN in the authorized account.")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", run_tag):
            raise ValueError("Set LAB_RUN_TAG to the approved LabRun tag value.")
        return cls(profile, account, stack_id, match[1], run_tag)

    def verify_identity(self, identity):
        arn = identity.get("Arn", "")
        if (identity.get("Account") != self.account or not identity.get("UserId") or
                not re.fullmatch(rf"arn:aws:(iam|sts)::{self.account}:.+", arn)):
            raise ValueError("STS identity is outside the locked AWS account.")

    def verify_stack(self, stack, ready=False):
        tags = {tag["Key"]: tag["Value"] for tag in stack.get("Tags", [])}
        if (stack.get("StackName") != self.name or stack.get("StackId") != self.stack_id or
                tags.get("Purpose") != PURPOSE or tags.get("LabRun") != self.run_tag):
            raise ValueError("Stack ARN, name or opt-in tags do not match the locked scope.")
        if ready and stack.get("StackStatus") not in READY:
            raise ValueError("The bound stack is still provisioning or needs inspection.")


def bound_outputs(stack, resources):
    outputs = {row["OutputKey"]: row["OutputValue"] for row in stack.get("Outputs", [])}
    physical = {row["LogicalResourceId"]: row.get("PhysicalResourceId") for row in resources
                if row.get("ResourceStatus") not in {"DELETE_COMPLETE", "DELETE_SKIPPED"}}
    if any(not physical.get(logical) or outputs.get(key) != physical[logical]
           for key, logical in PHYSICAL.items()):
        raise ValueError("The stack outputs do not match its physical resource inventory.")
    return outputs
