"""Static risk analysis for AWS IAM identity policies and role trust policies.

Works offline on policy JSON documents. It does not call AWS and needs no credentials.
"""
from __future__ import annotations

import fnmatch
import json
import logging
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

log = logging.getLogger(__name__)

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

# Actions that let a principal raise its own privileges or hand privileges to others.
PRIVILEGE_ESCALATION_ACTIONS = [
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:AttachUserPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachGroupPolicy",
    "iam:PutUserPolicy",
    "iam:PutRolePolicy",
    "iam:PutGroupPolicy",
    "iam:CreateAccessKey",
    "iam:UpdateLoginProfile",
    "iam:CreateLoginProfile",
    "iam:UpdateAssumeRolePolicy",
    "iam:PassRole",
    "sts:AssumeRole",
    "lambda:UpdateFunctionCode",
]

SENSITIVE_DATA_ACTIONS = [
    "s3:GetObject",
    "secretsmanager:GetSecretValue",
    "ssm:GetParameter",
    "ssm:GetParameters",
    "kms:Decrypt",
    "dynamodb:Scan",
]


@dataclass
class Finding:
    rule_id: str
    severity: str
    statement_index: int
    message: str
    recommendation: str

    def to_dict(self) -> dict:
        return asdict(self)


class PolicyError(ValueError):
    """Raised when a document is not a usable IAM policy."""


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _matches(granted: str, action: str) -> bool:
    """True if a granted action pattern (may contain wildcards) covers `action`."""
    return fnmatch.fnmatchcase(action.lower(), granted.lower())


def load_policy(path: str | Path) -> dict:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PolicyError(f"{path}: invalid JSON ({exc})") from exc
    validate_policy(doc)
    return doc


def validate_policy(doc: dict) -> None:
    if not isinstance(doc, dict) or "Statement" not in doc:
        raise PolicyError("policy must be an object with a 'Statement' key")
    for i, stmt in enumerate(_as_list(doc["Statement"])):
        if not isinstance(stmt, dict):
            raise PolicyError(f"statement {i} is not an object")
        if stmt.get("Effect") not in ("Allow", "Deny"):
            raise PolicyError(f"statement {i} has invalid Effect {stmt.get('Effect')!r}")


def analyze_identity_policy(doc: dict) -> list[Finding]:
    """Flag over-broad grants in an identity-based policy."""
    validate_policy(doc)
    findings: list[Finding] = []
    for i, stmt in enumerate(_as_list(doc["Statement"])):
        if stmt["Effect"] != "Allow":
            continue
        actions = _as_list(stmt.get("Action"))
        resources = _as_list(stmt.get("Resource"))
        has_condition = bool(stmt.get("Condition"))

        if "NotAction" in stmt:
            findings.append(Finding(
                "IAM005", "HIGH", i,
                "Allow with NotAction grants every action except the listed ones.",
                "Replace NotAction with an explicit list of required actions."))

        if "*" in actions and "*" in resources:
            findings.append(Finding(
                "IAM001", "CRITICAL", i,
                "Statement grants full administrator access (Action '*' on Resource '*').",
                "Scope to the specific actions and resources the workload needs."))
            continue

        service_wildcards = sorted({a for a in actions if a.endswith(":*")})
        if service_wildcards:
            findings.append(Finding(
                "IAM002", "HIGH", i,
                f"Service-wide wildcard actions: {', '.join(service_wildcards)}.",
                "List the individual API actions used (check access logs for actual usage)."))

        escalations = sorted({e for e in PRIVILEGE_ESCALATION_ACTIONS
                              for a in actions if _matches(a, e)})
        if escalations:
            sev = "HIGH" if "*" in resources else "MEDIUM"
            findings.append(Finding(
                "IAM003", sev, i,
                f"Privilege-escalation capable actions: {', '.join(escalations)}.",
                "Restrict to specific role/user ARNs and add conditions such as iam:PassedToService."))

        sensitive = sorted({s for s in SENSITIVE_DATA_ACTIONS
                            for a in actions if _matches(a, s)})
        if sensitive and "*" in resources and not has_condition:
            findings.append(Finding(
                "IAM004", "MEDIUM", i,
                f"Data-access actions on all resources with no condition: {', '.join(sensitive)}.",
                "Limit Resource to specific ARNs or add tag/attribute-based conditions (ABAC)."))
    return findings


def analyze_trust_policy(doc: dict, trusted_accounts: Iterable[str] = ()) -> list[Finding]:
    """Flag risky principals in a role trust (assume-role) policy."""
    validate_policy(doc)
    trusted = set(trusted_accounts)
    findings: list[Finding] = []
    for i, stmt in enumerate(_as_list(doc["Statement"])):
        if stmt["Effect"] != "Allow":
            continue
        principal = stmt.get("Principal", {})
        has_condition = bool(stmt.get("Condition"))
        if principal == "*" or "*" in _as_list(getattr(principal, "get", lambda _k: None)("AWS")):
            findings.append(Finding(
                "TRUST001", "CRITICAL", i,
                "Role can be assumed by any AWS principal ('*').",
                "Name the exact account or role ARNs allowed to assume this role."))
            continue
        aws_principals = _as_list(principal.get("AWS")) if isinstance(principal, dict) else []
        for p in aws_principals:
            account = _account_of(p)
            if account and trusted and account not in trusted:
                findings.append(Finding(
                    "TRUST002", "HIGH", i,
                    f"Trusts external account {account} that is not on the approved list.",
                    "Remove the account or record an approved exception with an owner and expiry."))
            if p.endswith(":root") and not has_condition:
                findings.append(Finding(
                    "TRUST003", "MEDIUM", i,
                    f"Trusts the whole account {account} (':root') without conditions.",
                    "Trust a specific role ARN, or add aws:PrincipalArn / sts:ExternalId conditions."))
        if isinstance(principal, dict) and "Federated" in principal and not has_condition:
            findings.append(Finding(
                "TRUST004", "HIGH", i,
                "Federated principal trusted without audience/subject conditions.",
                "Add conditions on the token audience and subject (for example for OIDC providers)."))
    return findings


def _account_of(principal: str) -> str | None:
    if principal.isdigit() and len(principal) == 12:
        return principal
    parts = principal.split(":")
    if len(parts) >= 5 and parts[0] == "arn":
        return parts[4] or None
    return None


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.statement_index, f.rule_id))
