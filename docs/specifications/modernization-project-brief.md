# Modernization Project Brief
Accepted D05: use a versioned handover artifact. Exact schema below is proposed; no implementation or migration authority conferred.

```json
{
  "schema_version": "1.0",
  "project_id": "WMP-001",
  "market": "PL",
  "language": "pl",
  "website": {
    "domain": "example.pl"
  },
  "assessment": {
    "audit_reference": "AUD-001",
    "evidence_references": [],
    "identified_opportunities": []
  },
  "requirements": {
    "preserve_domain": true,
    "preserve_content": true,
    "preserve_email": true,
    "customer_requirements": []
  },
  "financial_assessment": {
    "currency": "PLN",
    "annual_savings": null,
    "migration_cost": null
  },
  "recommended_solution": {
    "architecture": null,
    "rationale": [],
    "limitations": []
  },
  "approval": {
    "status": "pending"
  }
}
```
Synthetic example. Preserve provenance, versions, unresolved dependencies, scope and costs; null means unknown. Real customer briefs must not be committed publicly. Track B independently verifies identity, permissions, approved scope, recovery and release authorization. Approval status alone is not authorization. Track A must not invoke production-changing tools. Version compatibility and validation tests required before integration.
