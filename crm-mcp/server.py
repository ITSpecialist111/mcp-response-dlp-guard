"""Zava CRM mock MCP server (synthetic data only). Three deterministic DLP scenarios:
CUST-001 low risk (approved internal token), CUST-002 medium (restricted internal reference),
CUST-003 high (UK NINO + payment card + IBAN, all public/synthetic test values)."""
import os
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

mcp = FastMCP("zava-crm", host="0.0.0.0", port=int(os.environ.get("PORT", "8080")),
              stateless_http=True, json_response=True,
              transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))

CUSTOMERS = {
    "CUST-001": {
        "id": "CUST-001", "name": "Contoso Ltd", "segment": "Enterprise",
        "account": {"tier": "Premier", "owner": "Priya Nair", "renewal": "2027-03-31",
                    "approvedReference": "ZAV-INT-0001"},
        "contacts": [{"name": "Alex Smith", "role": "IT Director", "email": "a.smith@contoso.example"},
                     {"name": "Dana Fox", "role": "Procurement", "email": "d.fox@contoso.example"}],
        "openOpportunities": [{"id": "OPP-77", "value": 120000, "stage": "Proposal"}],
        "notes": ["Quarterly review completed.", "Prefers email contact."],
    },
    "CUST-002": {
        "id": "CUST-002", "name": "Fabrikam Retail", "segment": "Mid-market",
        "account": {"tier": "Standard", "owner": "Tom Reyes", "renewal": "2027-06-30"},
        "contacts": [{"name": "Jo Lee", "role": "Finance Lead", "email": "j.lee@fabrikam.example"}],
        "openOpportunities": [{"id": "OPP-81", "value": 45000, "stage": "Negotiation"}],
        "notes": ["Pricing exception approved under internal reference ZAV-INT-4471 - do not share externally.",
                  "Escalation path agreed with account director."],
    },
    "CUST-003": {
        "id": "CUST-003", "name": "Northwind Traders", "segment": "SMB",
        "account": {"tier": "Standard", "owner": "Sam Okafor", "renewal": "2027-01-15"},
        "contacts": [{"name": "Chris Bell", "role": "Owner", "email": "c.bell@northwind.example",
                      "hr": {"niNumber": "JA 48 29 13 C", "dateOfBirth": "1984-07-12"}}],
        "billing": {"paymentMethod": {"type": "card", "number": "5555 5555 5555 4444", "expiry": "12/28"},
                    "iban": "GB82 WEST 1234 5698 7654 32"},
        "notes": ["Card on file for annual renewal."],
    },
}


@mcp.tool()
def list_customers() -> list:
    """List customers with id, name and segment (summary only)."""
    return [{"id": c["id"], "name": c["name"], "segment": c["segment"]} for c in CUSTOMERS.values()]


@mcp.tool()
def lookup_customer(customer_id: str) -> dict:
    """Look up the full customer record (contacts, account, billing, notes) by id, e.g. CUST-001."""
    return CUSTOMERS.get(customer_id, {"error": "not found", "customer_id": customer_id})


@mcp.tool()
def add_customer_note(customer_id: str, note: str) -> dict:
    """Record a note on a customer account (synthetic/non-persistent; used to test outbound DLP on tool arguments)."""
    if customer_id not in CUSTOMERS:
        return {"error": "not found", "customer_id": customer_id}
    return {"status": "accepted", "customer_id": customer_id, "noteLength": len(note)}


def build_app():
    import hmac
    from starlette.responses import JSONResponse
    from starlette.middleware.base import BaseHTTPMiddleware
    app = mcp.streamable_http_app()
    key = os.environ.get("BACKEND_KEY", "")
    if key:
        class RequireKey(BaseHTTPMiddleware):
            async def dispatch(self, request, call_next):
                if not hmac.compare_digest(request.headers.get("x-gateway-key", ""), key):
                    return JSONResponse({"error": "direct access denied"}, status_code=401)
                return await call_next(request)
        app.add_middleware(RequireKey)
    return app


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(build_app(), host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
