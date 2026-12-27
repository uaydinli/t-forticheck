"""Read-only REST API."""
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from t_forticheck.analysis.basic import broad_allow_rules
from t_forticheck.analysis.nat import analyze_nat_inventory, analyze_vip_exposure
from t_forticheck.analysis.shadowing import detect_shadowed_policies
from t_forticheck.models import FirewallObject, PolicyRule
from t_forticheck.rag import DEFAULT_DB, search as rag_search

app = FastAPI(
    title="T-FortiCheck NSPM API",
    version="0.5.0",
    description="Read-only foundation; device write endpoints are not exposed.",
)


class AnalyzeRequest(BaseModel):
    rules: list[PolicyRule] = Field(default_factory=list)
    objects: list[FirewallObject] = Field(default_factory=list)


class RAGSearchRequest(BaseModel):
    query: str = Field(min_length=2, max_length=512)
    limit: int = Field(default=5, ge=1, le=20)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "mode": "read-only"}


@app.get("/api/v1/capabilities")
async def capabilities() -> dict[str, object]:
    return {
        "vendors": ["fortigate", "juniper_srx", "cisco", "opnsense", "pfsense"],
        "collection": "not_implemented",
        "configuration_writes": False,
        "tenant_isolation": "model_contract_only",
        "workflow": "planned",
        "analysis": [
            "broad_allow", "policy_shadowing", "vip_exposure", "vip_inventory",
            "nat_inventory", "central_snat_inventory",
        ],
        "nat_inventory": ["virtual_ip", "virtual_ip_group", "ip_pool", "central_snat_rule"],
        "rag": {"engine": "sqlite-fts5", "index": "local", "available": DEFAULT_DB.exists()},
    }


@app.post("/api/v1/analyze")
async def analyze(request: AnalyzeRequest) -> dict[str, object]:
    findings = broad_allow_rules(request.rules)
    findings.extend(detect_shadowed_policies(request.rules, request.objects))
    findings.extend(analyze_vip_exposure(request.rules, request.objects))
    findings.extend(analyze_nat_inventory(request.objects))
    return {
        "rules_analyzed": len(request.rules),
        "objects_supplied": len(request.objects),
        "findings": [item.model_dump(mode="json") for item in findings],
    }


@app.post("/api/v1/rag/search")
async def search_knowledge(request: RAGSearchRequest) -> dict[str, object]:
    try:
        results = rag_search(request.query, DEFAULT_DB, request.limit)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {"query": request.query, "results": results}
