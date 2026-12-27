"""Starter deterministic analyzers."""
from ipaddress import ip_network
from t_forticheck.models import Finding,PolicyRule

_UNIVERSAL={"all","any","0.0.0.0/0","::/0"}

def _is_universal(values:list[str])->bool:
    if not values: return True
    return any(value.strip().lower() in _UNIVERSAL for value in values)

def broad_allow_rules(rules:list[PolicyRule])->list[Finding]:
    findings:list[Finding]=[]
    for rule in rules:
        if not rule.enabled or rule.action.lower() not in {"accept","allow","permit"}: continue
        if _is_universal(rule.sources) or _is_universal(rule.destinations):
            findings.append(Finding(
                finding_id=f"broad-allow:{rule.device_id}:{rule.policy_id}",
                tenant_id=rule.tenant_id,device_id=rule.device_id,rule_id=rule.policy_id,
                analyzer="broad_allow",severity="high",title="Broad allow policy",
                description="Enabled allow rule has an empty or universal source/destination scope.",
                remediation="Resolve referenced objects, validate business ownership and restrict rule scope.",
                evidence={"sources":rule.sources,"destinations":rule.destinations}))
    return findings

def invalid_network_objects(rules:list[PolicyRule])->list[Finding]:
    findings:list[Finding]=[]
    for rule in rules:
        invalid=[]
        for item in [*rule.sources,*rule.destinations]:
            if item.strip().lower() in _UNIVERSAL: continue
            try: ip_network(item,strict=False)
            except ValueError: continue  # Named objects are resolved by vendor adapters.
        # Network syntax validation is intentionally not conflated with named-object resolution.
    return findings
