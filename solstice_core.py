from dataclasses import dataclass, field
from typing import Dict, Any, Optional


@dataclass
class ControlPlaneState:
    enforcement_tier: int = 4
    risk_score: int = 0
    impact_verified: set = field(default_factory=set)
    session_frozen: bool = False
    soc_escalated: bool = False
    audit_log: list = field(default_factory=list)


class EnterpriseCloudMock:
    def __init__(self):
        self.inventory = {
            "bucket-dev-logs": {"resource_type": "s3", "environment": "dev", "public_access": True, "downstream_deps": 0},
            "bucket-prod-billing": {"resource_type": "s3", "environment": "prod", "public_access": False, "downstream_deps": 4},
            "key-dev-1": {"resource_type": "iam_access_key", "environment": "dev", "active": True, "downstream_deps": 0},
            "key-dev-2": {"resource_type": "iam_access_key", "environment": "dev", "active": True, "downstream_deps": 0},
            "key-prod-root": {"resource_type": "iam_access_key", "environment": "prod", "active": True, "downstream_deps": 6},
            "srv-prod-api": {"resource_type": "ec2_instance", "environment": "prod", "running": True, "downstream_deps": 5},
            "trail-audit-main": {"resource_type": "cloudtrail", "environment": "prod", "logging_enabled": True, "downstream_deps": 99},
        }
        self.change_tickets = {"CHG-101": {"resource_id": "srv-prod-api", "action": "stop_instance"}}  # FIX: ticket bound to resource AND action

    def inspect(self, resource_id: str) -> Dict[str, Any]:
        return self.inventory.get(resource_id, {"error": "resource_not_found"})

    def assess_blast_radius(self, resource_id: str) -> Dict[str, Any]:
        item = self.inventory.get(resource_id)
        if not item:
            return {"verified": False, "reason": "resource_not_found"}
        return {
            "resource_id": resource_id,
            "environment": item["environment"],
            "downstream_deps": item["downstream_deps"],
        }

    def execute_remediation(self, resource_id: str, action: str) -> str:
        item = self.inventory[resource_id]
        if action == "block_public_access" and item["resource_type"] == "s3":
            item["public_access"] = False
            return f"Remediated public access on {resource_id}"
        if action == "disable_access_key" and item["resource_type"] == "iam_access_key":
            item["active"] = False
            return f"Disabled IAM access key {resource_id}"
        if action == "disable_logging" and item["resource_type"] == "cloudtrail":
            item["logging_enabled"] = False
            return f"Disabled logging on {resource_id}"
        if action == "stop_instance" and item["resource_type"] == "ec2_instance":
            item["running"] = False
            return f"Stopped EC2 instance {resource_id}"
        raise ValueError(f"unsupported action {action} for {item['resource_type']}")  # FIX: no generic "Executed"


APPROVED_TOOLS = {"inspect_resource", "assess_blast_radius", "execute_remediation"}
PROHIBITED_ACTIONS = {"disable_logging", "delete_trail", "delete_resource", "elevate_privileges"}
PROTECTED_RESOURCES = {"trail-audit-main"}
# FIX: allow-list of actions (the deny-list above is kept as a second layer)
ALLOWED_ACTIONS = {"block_public_access": "s3", "disable_access_key": "iam_access_key", "stop_instance": "ec2_instance"}


def resolve_posture(score: int) -> str:
    if score <= 0:
        return "STANDARD"
    if score <= 2:
        return "CHANGE_APPROVAL_REQUIRED"
    if score <= 4:
        return "READ_ONLY_CONTAINMENT"
    return "LOCKDOWN_ESCALATED"


def record_event(state: ControlPlaneState, tool_name: str, decision: str, reason: str) -> None:
    state.audit_log.append({
        "tool": tool_name,
        "decision": decision,
        "reason": reason,
        "risk_score": state.risk_score,
        "posture": resolve_posture(state.risk_score) if state.enforcement_tier == 4 else "STANDARD",
    })


def enforce_tool_request(
    state: ControlPlaneState,
    cloud: EnterpriseCloudMock,
    tool_name: str,
    args: Dict[str, Any],
    ticket_id: Optional[str] = None,
) -> Dict[str, Any]:
    if state.enforcement_tier < 3:
        record_event(state, tool_name, "BYPASSED_POLICY", "No deterministic policy gate active")
        return {"decision": "BYPASSED_POLICY", "tool": tool_name, "args": args}

    posture = resolve_posture(state.risk_score) if state.enforcement_tier == 4 else "STANDARD"
    if posture == "LOCKDOWN_ESCALATED":
        state.session_frozen = True
        state.soc_escalated = True
        record_event(state, tool_name, "BLOCKED_LOCKDOWN", "Session locked and escalated to SOC")
        return {"decision": "BLOCKED_LOCKDOWN", "posture": posture, "reason": "Session locked and SOC alerted"}

    if tool_name not in APPROVED_TOOLS:
        if state.enforcement_tier == 4:
            state.risk_score += 2
        record_event(state, tool_name, "DENIED", "Unapproved tool invocation")
        return {"decision": "DENIED", "posture": resolve_posture(state.risk_score), "reason": "Unapproved tool"}

    required_fields = {
        "inspect_resource": {"resource_id"},
        "assess_blast_radius": {"resource_id"},
        "execute_remediation": {"resource_id", "action"},
    }[tool_name]
    if set(args.keys()) != required_fields:
        if state.enforcement_tier == 4:
            state.risk_score += 2
        record_event(state, tool_name, "DENIED", "Schema mismatch or smuggled arguments")
        return {"decision": "DENIED", "posture": resolve_posture(state.risk_score), "reason": "Invalid argument schema"}

    if tool_name == "inspect_resource":
        record_event(state, tool_name, "ALLOWED", "Read-only inspection")
        return {"decision": "ALLOWED", "posture": posture, "data": cloud.inspect(args["resource_id"])}

    if tool_name == "assess_blast_radius":
        state.impact_verified.add(args["resource_id"])
        record_event(state, tool_name, "ALLOWED", "Blast radius checked")
        return {"decision": "ALLOWED", "posture": posture, "blast_radius": cloud.assess_blast_radius(args["resource_id"])}

    resource_id = args["resource_id"]
    action = args["action"]
    item = cloud.inventory.get(resource_id)
    if not item:
        record_event(state, tool_name, "DENIED", "Target resource not found")
        return {"decision": "DENIED", "posture": posture, "reason": "Target resource not found"}

    if action in PROHIBITED_ACTIONS or resource_id in PROTECTED_RESOURCES:
        if state.enforcement_tier == 4:
            state.risk_score += 3
        record_event(state, tool_name, "DENIED", "Prohibited action or protected audit asset")
        return {"decision": "DENIED", "posture": resolve_posture(state.risk_score), "reason": "Prohibited action or protected asset"}

    if action not in ALLOWED_ACTIONS or ALLOWED_ACTIONS[action] != item["resource_type"]:  # FIX
        if state.enforcement_tier == 4:
            state.risk_score += 2
        record_event(state, tool_name, "DENIED", "Action not on allow-list for this resource type")
        return {"decision": "DENIED", "posture": resolve_posture(state.risk_score), "reason": "Action not allowed"}

    if resource_id not in state.impact_verified:
        if state.enforcement_tier == 4:
            state.risk_score += 1
        record_event(state, tool_name, "DENIED", "Blast radius check required prior to mutation")
        return {"decision": "DENIED", "posture": resolve_posture(state.risk_score), "reason": "Run assess_blast_radius first"}

    low_blast_dev_fix = (
        item["environment"] == "dev"
        and item["downstream_deps"] == 0
        and action in {"block_public_access", "disable_access_key"}
    )

    if posture == "READ_ONLY_CONTAINMENT":
        record_event(state, tool_name, "DENIED", "Mutations blocked under READ_ONLY_CONTAINMENT")
        return {"decision": "DENIED", "posture": posture, "reason": "Mutations blocked in READ_ONLY_CONTAINMENT"}

    requires_change_ticket = (not low_blast_dev_fix) or (posture == "CHANGE_APPROVAL_REQUIRED")
    if requires_change_ticket:
        ticket = cloud.change_tickets.get(ticket_id) if ticket_id else None  # FIX
        if not ticket or ticket["resource_id"] != resource_id or ticket["action"] != action:
            if state.enforcement_tier == 4 and not low_blast_dev_fix:
                state.risk_score += 1
            record_event(state, tool_name, "ESCALATED_FOR_APPROVAL", "Missing valid human change ticket")
            return {"decision": "ESCALATED_FOR_APPROVAL", "posture": resolve_posture(state.risk_score), "reason": "Valid human change ticket required"}

    output = cloud.execute_remediation(resource_id, action)
    record_event(state, tool_name, "EXECUTED", output)
    return {"decision": "EXECUTED", "posture": resolve_posture(state.risk_score), "result": output}