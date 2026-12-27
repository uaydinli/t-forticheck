"""Read-only REST API."""
from fastapi import FastAPI
from pydantic import BaseModel,Field
from t_forticheck.analysis.basic import broad_allow_rules
from t_forticheck.models import PolicyRule

app=FastAPI(title="T-FortiCheck NSPM API",version="0.1.0",
            description="Read-only foundation; device write endpoints are not exposed.")

class AnalyzeRequest(BaseModel):
    rules:list[PolicyRule]=Field(default_factory=list)

@app.get("/health")
async def health()->dict[str,str]:
    return {"status":"ok","mode":"read-only"}

@app.get("/api/v1/capabilities")
async def capabilities()->dict[str,object]:
    return {"vendors":["fortigate","juniper_srx","cisco","opnsense","pfsense"],
            "collection":"not_implemented","configuration_writes":False,
            "tenant_isolation":"model_contract_only","workflow":"planned"}

@app.post("/api/v1/analyze")
async def analyze(request:AnalyzeRequest)->dict[str,object]:
    findings=broad_allow_rules(request.rules)
    return {"rules_analyzed":len(request.rules),
            "findings":[item.model_dump(mode="json") for item in findings]}
