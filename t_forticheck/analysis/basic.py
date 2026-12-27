"""Deterministic starter analyzers; no device access and no automatic remediation."""
from collections import defaultdict
from t_forticheck.models import Finding, PolicyRule


def disabled_or_empty_rules(rules: list[PolicyRule]) -> list[Finding]:
    findings: list[Finding] = []
    for rule in rules:
        if not rule.enabled:
            continue
        if rule.action.lower() in {"accept", "permit", "allow"} and (
            not rule.sources or "all" in {x.lower() for x in rule.sources}
        ) and (
            not rule.destinations or "all" in {x.lower() for x in rule.destinations}
        ):
            findings.append(Finding(
                finding_id=f"broad-rule:{rule.device_id}:{rule.policy_id}",
                tenant_id=rule.tenant_id,
                device_id=rule.device_id,
                rule_id=rule.policy_id,
                analyzer="broad_rule",
                severity="high",
                title="Broad allow rule",
                description="Allow policy has empty or universal source/destination scope. "
                            "Confirm intended exposure and object resolution.",
                remediation="Review business owner, restrict source/destination scope, "
                            "and validate service constraints.",
                evidence={"sources": rule.sources, "destinations": rule.destinations},
            ))
    return findings


def duplicate_policy_names(rules: list[PolicyRule]) -> list[Finding]:
    grouped: dict[tuple[str, str], list[str]] = defaultdict(list)
    for rule in rules:
        if rule.name:
            grouped[(rule.device_id, rule.name)].append(rule.policy_id)
    findings: list[Finding] = []
    for (device_id, name), policy_ids in grouped.items():
        if len(policy_ids) > 1:
            first = rules[0]
            findings.append(Finding(
                finding_id=f"duplicate-name:{device_id}:{name}",
                tenant_id=first.tenant_id,
                device_id=device_id,
                analyzer="duplicate_policy_name",
                severity="low",
                title="Duplicate policy name",
                description=f"Multiple policies use the name {name!r}.",
                evidence={"policy_ids": policy_ids},
            ))
    return findings
